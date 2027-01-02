<p align="center"><img src="https://raw.githubusercontent.com/Samrudh2006/beaconhunter/main/docs/img/beaconhunter-header.svg" alt="BeaconHunter: precision 0.815 and recall 1.000 on held-out captures, 1,477.1 MB through the engine in 30.3 s, 17 of 17 malware captures detected" width="940"></p>

<p align="center">
  <a href="https://samrudh2006.github.io/beaconhunter/"><img alt="Live page" src="https://img.shields.io/badge/live-page-0f5c4a?style=flat-square"></a>
  <a href="https://github.com/Samrudh2006/beaconhunter/actions"><img alt="CI" src="https://github.com/Samrudh2006/beaconhunter/actions/workflows/tests.yml/badge.svg"></a>
  <img alt="tests: 784" src="https://img.shields.io/badge/tests-784-0f5c4a?style=flat-square">
  <img alt="python 3.9+" src="https://img.shields.io/badge/python-3.9%2B-0f5c4a?style=flat-square">
  <a href="LICENSE"><img alt="licence: MIT" src="https://img.shields.io/badge/licence-MIT-0f5c4a?style=flat-square"></a>
  <a href="https://doi.org/10.5281/zenodo.25574281"><img alt="DOI" src="https://zenodo.org/badge/DOI/10.5281/zenodo.25574281.svg"></a>
</p>

**784 tests**, CI green - `python -m pytest` runs them on every push, and `scripts/check_test_count.py` fails when this line stops matching what the suite collects.

**BeaconHunter scores a packet capture for command and control, and shows the arithmetic.** It reads pcap and pcapng, builds flows, and ranks the ones that look like an implant checking in: periodicity with jitter, sessions held open against a bare address, DNS tunnel structure, and JA3/JA3S fingerprints. Every finding carries the components of its score, so an analyst can disagree with a number instead of a verdict. It is for the analyst who has a capture and no intel feed, and for the one who has both and wants the evidence to survive review.

### Try it now

**<https://samrudh2006.github.io/beaconhunter/>** - the engine runs in the tab through Pyodide. Load the sample capture and read the flows it flags, with the score breakdown beside each one. No install, no account, no key. "Use now" on the page opens the console.

### Screenshots

| The page, with the measured strip | Running a capture in the tab |
| --- | --- |
| <img src="https://raw.githubusercontent.com/Samrudh2006/beaconhunter/main/docs/img/bh-hero.png" alt="The BeaconHunter landing page" width="640"> | <img src="https://raw.githubusercontent.com/Samrudh2006/beaconhunter/main/docs/img/bh-run.png" alt="The console after Use now, showing the published result for the bundled capture" width="640"> |
| What a visitor sees: the one-line claim, and directly under it the four numbers the tool is judged on - precision 0.815, recall 1.000, held-out precision 0.815, and the 2 flags on unlabelled addresses named on the page beside the one miss. Read from `results/eval.json` and `results/holdout.json`. | The console on a real capture: flows ranked, the score beside each, and the components that produced it. The same engine, compiled to run in the tab rather than a port of it. Captured from <https://samrudh2006.github.io/beaconhunter/> and its demo, not from a local build, and re-taken after the palette change so the pictures match the page. |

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

### How it works, A to Z

1. **Read.** `pcap.py` opens classic pcap and pcapng in either byte order, with microsecond or nanosecond timestamps, from Ethernet, Linux cooked or raw IP. A file it cannot read ends in one line and a non-zero exit code; a file it can only partly read says which block was short.
2. **Decode.** `packet.py` walks the link, IP, TCP and UDP layers; `http.py` finds an HTTP request behind a length prefix, and says whether the Host is an IP literal.
3. **Build flows.** `flows.py` keeps one bidirectional table with per-direction timestamps, bytes and payload, which is what every detector reads.
4. **Score beacons.** `beacon.py` measures beat coverage, robust jitter, payload consistency, destination rarity and anomaly, and adds them up. Each component is printed with the score.
5. **Score sessions.** `session.py` covers the traffic a schedule misses: a long connection, a check-in to a bare address, a client that uploaded half the session.
6. **Read DNS and TLS.** `dnstunnel.py` scores per-domain tunnel structure; `tls.py` parses ClientHello and JA3, and the server side gets JA3S so one server configuration is one value.
7. **Decide, then export.** A finding above the published line leaves as a Sigma rule, a STIX indicator and a one-page case ticket - and `ticket --webhook URL` posts that same ticket JSON to a case queue, failing the run if it is refused - and the ones below the line are counted rather than hidden.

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
on 27 public captures, not a feature list.

![A recorded session: analyse a capture, export the rule, write the ticket, decide the case, and the next run honouring that decision](https://raw.githubusercontent.com/Samrudh2006/beaconhunter/main/docs/demo/beaconhunter-session.gif)

One recorded terminal session, seven seconds, nothing edited:
[the cast file](https://github.com/Samrudh2006/beaconhunter/blob/main/docs/demo/session.cast) is beside the recording. It runs
`analyze` on a capture, `export` the Sigma rule for the finding that crossed the
line, writes the `ticket`, marks the endpoint benign with `case mark`, and shows
the next `analyze --suppress` holding that finding back.

### Your own infrastructure is annotated, not suppressed

`analyze --declared my-infrastructure.json` takes a JSON list of the hosts and
destinations you already know are yours:

```json
[
  {"host": "10.20.4.7", "note": "backup server", "declared_on": "2026-12-29"},
  {"destination": "storage.example.net", "note": "offsite backup", "declared_on": "2026-12-29"}
]
```

A finding that matches keeps its score, keeps its place in the ranking, and gains a
note saying who declared it and when. Nothing is removed, re-scored or hidden, the
declared list travels inside the result so the artefact you hold contains the reason
as well as the finding, and the run prints the flagged count twice - the whole number,
and how much of it sits on infrastructure you declared.

That is a deliberate limit rather than a missing feature. A list that removes alerts
makes the headline rate depend on a file nobody can audit from the page; this tool's
argument is that a quiet number has to be a measured one. `tests/test_declared.py`
holds the line: the same capture analysed with and without declarations produces
identical scores, identical flagged counts and identical ordering.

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
it would take. Coverage counts come from the 22 labelled endpoints in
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

`eval` writes the layout the rest of the repository reads: `results/eval.json`, `results/index.json` and one JSON per capture in `results/captures/`. It scores with the two intel tables the published numbers were measured with, both committed here: `data/popular-domains-top1m.csv.gz` (Tranco, all 1,000,000 rows, shipped in rank order without a rank column - the position is the rank, which is the same table in 6.8 MB instead of 9.7 MB) and `data/ip2asn-v4.tsv.gz` (iptoasn). A shorter list is not free, and that was measured rather than assumed: truncating the shipped list to 100,000 rows moves the flagged count on the CIC Monday capture from 7 to 10, and to 200,000 rows moves it to 9, because the engine reads a rank between 100,000 and a million as 0.35 of benign evidence. `results/popular_truncation.json` holds the whole-corpus comparison at 100k, 200k and 400k rows; no truncation leaves every score unchanged, so none ships. Lazy-fetching the list when a capture needs it was measured the same way before it was built: with the table absent, 15 of 24 captures change a score, so a fetch on first use would fire on most loads and add a failure mode for nothing. It is not built ([`results/rarity_need.json`](https://github.com/Samrudh2006/beaconhunter/blob/main/results/rarity_need.json)). The run records each table's path, sha256 and row count in `results/eval.json` under `intel`, and it fails with a clear message when one is missing rather than quietly scoring without the SNI and telemetry suppression, which flags Microsoft and AWS telemetry as beacons. `python -m beaconhunter fetch-intel` rebuilds both tables, plus the abuse.ch JA3 blocklist, from their publishers; the captures themselves are always downloaded from the publisher and never re-hosted.

## Measured

Measured on 27 public captures: 17 malware-traffic infections (each with its own published IOC write-up), 7 benign captures (three publisher controls and three CSE-CIC-IDS2017 working-hours captures), 1 DNS tunnel capture. The timing bench runs on all 24: 2.60 M packets, 505 k flows, 1477 MB, analysed in 30.3 seconds on one vCPU of an AMD EPYC 9654 96-Core Processor, with the page cache warmed by reading every capture once first (48.7 MB/s, 86 k packets/s, peak memory 345.5 MB), the median of 3 invocations that spread 4.2 percent. This figure is a property of the host, not only of the tool: across the two hosts measured it moved from 17.37 s (calibration not recorded) to 30.3 s (calibration 0.337 s for a fixed 3,000,000-iteration loop), so a reader on another machine should time the calibration loop first and scale before comparing. The two endpoints are not commensurable - the earlier host was never calibrated, because the loop did not exist when it was measured - so the ratio between them is not a scaling factor; scale against the calibrated host's figure and calibrate your own machine the same way. An earlier measurement of 15.61 s at commit 8f933e6 on 2026-12-29 was taken with no CPU model recorded, could not be reproduced at any commit on the machine that re-measured it, and is withdrawn rather than superseded: a figure whose machine cannot be named is not reproducible by anyone. Throughput here is a property of the machine as much as of the tool - the same corpus on a cold page cache took 29.15 s against 19.34 s warm, a 50 percent swing from the kernel alone - so this number is not a comparison to another tool's number taken elsewhere. Most of that time is the two week-long web-server captures; a single infection capture of 20 to 70 MB is scored in under a third of a second. The timings come from [`scripts/bench.py`](https://github.com/Samrudh2006/beaconhunter/blob/main/scripts/bench.py) and are committed in [`results/bench.json`](https://github.com/Samrudh2006/beaconhunter/blob/main/results/bench.json). Where that time goes was profiled rather than guessed: over the same 24 captures and 2603094 packets, decoding packets is 33.3% of the run, the flow table 29.4%, reading records 21.4% and the detectors 15.8% ([`scripts/profile_stages.py`](https://github.com/Samrudh2006/beaconhunter/blob/main/scripts/profile_stages.py), [`results/profile.json`](https://github.com/Samrudh2006/beaconhunter/blob/main/results/profile.json)). Profiling costs about a factor of two, so those are shares of a profiled run and not the throughput above. They are the median of three profiled runs, because the shares move between runs on an unchanged box: at most 3.8 points for reading, 1.8 for decoding, 1.4 for the flow table and 0.7 for the detectors, which is why they are quoted to one decimal and no further. The detectors are the cheapest part, which is the opposite of where a detector project usually spends its time.

The rate is measured on 24 of the 27 captures - the set the benchmark was run on before the corpus grew - while precision and recall are quoted over all 27. The three the bench does not carry are seven days of web-server scans, which is flow-dense - 216,726 extra flows for 53 MB - and the first 200 MB of two more CIC-IDS2017 working hours; a bench that included them would report a lower rate as a property of scan and daytime traffic, not because the engine got slower. The rate in this file is the 24-capture one.

| detector | threshold | true positives | false positives | precision | recall | captures hit | read from |
|---|---:|---:|---:|---:|---:|---:|---|
| periodic beacons | 55 | 12 | 5 | **0.706** | 0.455 | 9 / 17 | `results/eval.json` -> `beacons` |
| sustained sessions | 50 | 18 | 0 | **1.000** | 0.818 | 15 / 17 | `results/eval.json` -> `sessions` |
| both detectors | – | 22 | 3 | **0.815** | **1.000** | 17 / 17 | `results/eval.json` -> `combined` |
| DNS tunnelling | 50 | 1 | 7 | **1.000** | 1.000 | 1 / 1 | `results/eval.json` -> `dns` |

![Precision and recall per detector](https://raw.githubusercontent.com/Samrudh2006/beaconhunter/main/docs/charts/precision-recall.svg)

What exactly is counted: precision is per flagged finding; recall is per labelled C2 endpoint, so 22 of the 22 endpoints were flagged across 17 of the 17 malware captures. No flagged flow sits on a capture the corpus labels benign: that count is 0. Two flagged flows are ambiguous, both inside one malware capture, on an address that is not its labelled command and control - the label names 34.130.217.52 and says nothing about 194.67.193.206, so those two are neither a labelled C2 nor traffic the label asserts is benign, and the published precision counts them as false (0.913, 21 of 23) while a denominator that counts only label-asserted benign traffic gives 1.000 (21 of 21). The nine the CIC working-hours captures used to contribute are gone, and docs/FALSE-POSITIVES.md says what removed them. The one missed endpoint comes from `2024-06-17`, added on 24 December to test the telemetry discount: `2024-06-17` has a labelled C2 at `34.130.217.52` on Google Cloud (AS396982) that the discount scores at 36.2 against a cutoff of 55, where the same flow scores 68.0 with no discount at all. That is the discount's cost, stated as a number rather than a caveat. Every row is reproducible from the committed per-capture JSON in [`results/captures`](https://github.com/Samrudh2006/beaconhunter/blob/main/results/captures) and the labels in [`data/manifest.json`](https://github.com/Samrudh2006/beaconhunter/blob/main/data/manifest.json).

The page counts three things, and they are not the same thing: the labelled C2 endpoints this tool found (22 of 22), the flags that sit on an address no publisher labelled (2, both inside the Matanbuchus capture, none on benign traffic), and the false positives on benign traffic (0). Precision 0.815 counts the unlabelled two as false, which is the stricter reading; 22 of 22 is what is left when a flag on an address nobody labelled is treated as unknown rather than wrong. The slow-beat rule does not reach the two unnamed Azure check-ins in other captures: it requires the beat to land on the beat, at 0.7 coverage or better, and 104.208.203.90 lands half its gaps on the median. That is a limit stated in the tool's own words, and it is the right way round - a rule that calls a scattered series regular because two of its gaps sit near the median flags ordinary traffic, which is worse than missing an unusual beacon.

**The benign side is real traffic, and it is where the false positives are.** Five captures from CSE-CIC-IDS2017 (Monday to Friday working hours, each the first 200 MB of the publisher's pcap, fetched by HTTP range request; Thursday and Friday joined on 2 January) are in the corpus. They are 2017 corporate traffic and that limits what the rate means, but they are the first benign traffic this project has scored that was not chosen by a malware publisher, and they cost the number its shine: 0, 0, 3, 0 and 0 beacon findings at the cutoff of 55 today, after 7, 2 and 0 before 1 January, every one of those a single HTTP connection refreshing on a fixed interval; those nine made up nine of the eleven false positives the row above used to carry. They are gone as of 1 January: the beacon score now treats a single connection carrying a well-formed HTTP request as a web fetch rather than a check-in schedule, which took the benign captures to 0 findings and the combined row to precision 0.815, 22 TP / 3 FP / 0 FN and 2 ambiguous flows. [docs/FALSE-POSITIVES.md](https://github.com/Samrudh2006/beaconhunter/blob/main/docs/FALSE-POSITIVES.md) names them.

**And as a rate, because a count depends on the corpus.** Over the 9 captures the corpus labels benign - 1,224 MB of traffic with no labelled command and control in it - the tool makes 3 findings: **2.5 findings per gigabyte scanned**, all three on the Thursday prefix and all three described in the paragraph above. The 2 remaining false positives sit inside malware captures and are not part of that rate. It is a rate over "traffic with no C2 in it", not over a quiet office network, because three of those six captures are the CIC ones above, which carry scans and attacks. [`results/fp_rate.json`](https://github.com/Samrudh2006/beaconhunter/blob/main/results/fp_rate.json) is recomputed from the per-capture results by `scripts/measure_fp_rate.py`, and `scripts/check_fp_rate.py` fails when it drifts.

Two earlier layers of the paragraph above are now history rather than current, and they are kept because they are the reason the intel table changed: when the CIC captures first joined they cost 8, 3 and 0 findings and took the combined row from 0.900 to 0.618 (21 TP / 13 FP), and before the intel table moved to the full 1M-row Tranco list they produced 20, 18 and 0 findings.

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
| DowntheDRAIN, 83.141.88.113:8133 | 69 short `POST /api/t` check-ins, fixed 1214 B replies, irregular bursts | beacon score 20.6 against a 55 line |

Two changes close all four, both read from the packets. [`beaconhunter/http.py`](https://github.com/Samrudh2006/beaconhunter/blob/main/beaconhunter/http.py) recognises an HTTP request behind a length prefix: it skips up to eight leading NUL bytes, parses the request line and headers, and reports whether the Host is an IP literal. The session detector gains two facts from that: +15 when an HTTP request addresses the server by IP literal instead of by name, and +20 when the client addressed the server by IP literal and sent at least half of the session's bytes in a session of 20 or more packets. The direction test is the load-bearing half: without it two bare-IP download hosts (94.26.0.162:80 and 2.56.127.220:80, both fetching a file from an address) cross the line and precision falls to 0.783. With it they sit at 45, five points below the cutoff, and the four endpoints above land at 55, 50, 60 and 55.

DowntheDRAIN is caught by the session detector and still not by the beacon detector, and the README keeps both truths: its 69 POSTs arrive in 16 bursts over 545 seconds (check-ins less than five seconds apart count as one burst), with start-to-start gaps from 3.3 to 78.4 seconds, so the beacon detector measures no schedule and scores it 20.6. What the session detector sees is that every one of those check-ins is an HTTP POST addressed to an IP literal.

### Does the number survive a capture it has never seen?

The threshold was picked by looking at all 27 captures, which is tuning on the test set. [`scripts/holdout.py`](https://github.com/Samrudh2006/beaconhunter/blob/main/scripts/holdout.py) measures how much that flatters the result with leave-one-capture-out cross-validation: hold one capture out, choose the threshold that scores best on the other 23, then score the held-out capture with it, and repeat for every capture. Nothing is re-analysed, it reads the per-candidate scores already in [`results/eval.json`](https://github.com/Samrudh2006/beaconhunter/blob/main/results/eval.json), so the check is cheap enough to run in CI.

| detector | threshold picked per fold | tuned on all 27 captures | held out |
|---|---|---|---|
| **either detector, which is what the tool ships** | chosen per fold; session 50 in all 27 | 22 TP / 3 FP / 0 FN, precision 0.815, recall 1.000 | **22 TP / 3 FP / 0 FN, precision 0.815, recall 1.000, F1 0.898; the 2 unlabelled flags counted false** |
| periodic beacons, alone | 55 in 27 folds | 10 TP / 5 FP / 12 FN, precision 0.667, recall 0.455 | 10 TP / 5 FP / 12 FN, precision 0.667, recall 0.455 |
| sustained sessions | 50 in all 24 folds | 18 TP / 0 FP / 4 FN, precision 1.000, recall 0.818 | 18 TP / 0 FP / 4 FN, precision 1.000, recall 0.818 |

**This parameter was fitted on all 27 captures.** `BENIGN_DISCOUNT` was chosen by measuring 0.51, 0.55 and 0.60 over the whole corpus, so for this one parameter the held-out rows below are in-sample and should be read as such. The detector's own thresholds are still chosen per fold; the discount is not. The F1 of 1.000 is a fitted number, not a held-out one. **And the split says the corpus cannot choose.** Choosing the discount on one half of the captures and scoring the other half (`scripts/measure_discount_split.py`, halves by manifest order, 8 to 9 malware and 3 benign per side) gives every candidate the same score on both fitting halves: at the published cutoffs of beacon 55 and session 50, 0.45, 0.51, 0.55 and 0.60 all produce 14 TP / 7 FP on one half and 14 TP / 4 FP on the other. Re-measured over the 24 captures the corpus holds now, that is the whole of what the split says: the four candidates are still indistinguishable, so the corpus cannot choose between them, and each half now carries false positives of its own - 7 and 4 - where the 18-capture corpus gave zero. 0.55 is kept with that label rather than presented as a fitted number. 0.55 is kept with that label; the alternative reading, reverting to 0.45 and naming the two findings again, is recorded in `results/discount_split.json`.

The first row is the one to read: BeaconHunter fires when either detector does, so the number that matches what it claims is the combined one, and 21 of the 22 labelled endpoints are found on a capture the thresholds never saw. The two rows under it say how each half does alone - and they are why the combined row exists, because each detector misses endpoints the other one names. The 2 FP in the beacon-alone row are the same two ambiguous flows the combined row carries, counted against a detector that, on its own, has no second detector to explain them; the combined row states them as ambiguous rather than as false positives. These rows count endpoints, and the session detector now keeps one row per endpoint, so its findings and its endpoints are the same number here and in the table above. The session detector chooses 50 in all 24 folds and its held-out row is identical to the published one, so for it the tuning costs nothing measurable. The beacon detector is where the tuning costs something: with benign traffic in the corpus it picks 55 in all 24 folds, and the held-out row is 9 TP / 2 FP / 13 FN, identical to the row tuned on everything, because there is only one threshold in play. That gap is published rather than smoothed over. The published 55 is kept because it is the threshold the sweep chose over the whole corpus, and the held-out row is published next to it rather than replaced by it. Full per-fold output is in [`results/holdout.json`](https://github.com/Samrudh2006/beaconhunter/blob/main/results/holdout.json).

Each miss now says what kind of miss it is, because the three kinds point at different work. Of the 13 beacon endpoint misses across the folds, **8 are captures where nothing named the endpoint at all** - a detector that does not see the traffic, not a scoring problem - 2 are near misses under the fold's own cutoff and 3 sit far below it. Both session misses are the first kind. That breakdown is in `results/holdout.json` under each fold's `misses`, and the facts page carries it as a row.

### The false positives, and the exclusion that removes half of them

5 findings at the published cutoffs. Three are on the Thursday CIC working-hours
prefix - `152.163.56.2`, `151.101.1.181`, `23.15.4.8`, unnamed, plain HTTP on port 80,
a ten-second rhythm inside a single connection - and two are on the 2024-06-17 capture,
the Windows telemetry endpoints whose names never appear in their own traffic. None is
malware.

The Friday prefix, which the corpus carries since the wider benign measurement, produces
none: its eighteen candidates were all named destinations (ad-tech hosts such as
`conversionlogic.net`, `mdotm.com`, `adbrn.com`) with a rhythm faster than 30 s inside one
connection, and the rule refuses that shape by name and says why - a check-in implies
reconnection, and a rhythm inside one connection to a destination the client named is not
reconnecting to anything. The three Thursday findings are the honest remainder: unnamed,
so the rule cannot tell them apart from the corpus's own IP-literal command and control.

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

**QUIC.** 27 QUIC version 1 flows appear across 6 of the 24 captures (Matanbuchus, GhostWeaver, both SmartApeSG NetSupport captures, both DowntheDRAIN captures), every one of them to a CDN address in the Akamai and Amazon ranges. The header is parsed: version, packet type, connection IDs, and the flow is scored for periodicity like any other flow. The handshake inside an Initial packet is encrypted with keys derived from the connection ID, so no TLS fingerprint is claimed for it, and the tool says that rather than leaving a blank. A UDP flow to a QUIC port that does not parse as QUIC raises a warning instead of being dropped quietly.

**What that measures and what it does not.** QUIC support is exercised on real traffic for identification and scoring, not for detection: none of the labelled C2 endpoints in this corpus used QUIC, so there is no QUIC detection number to report and none is claimed. DTLS is not parsed at all.

![Beacon threshold sweep](https://raw.githubusercontent.com/Samrudh2006/beaconhunter/main/docs/charts/threshold-sweep.svg)

The beacon threshold sits at 55, and the sweep no longer argues against moving it: at 55 the detector flags 9 findings with no false positive, 50 keeps those 9 with none, 45 finds one more endpoint and still no false positive, and 40 finds nothing extra for three. Going up to 60 loses two true positives. That makes the threshold choice due for re-measurement rather than settled - 45 would now cost nothing in sample - and it is left at 55 until that re-measurement lands, because a threshold change moves every published row. The charts on this page and the pipeline diagram are drawn from the same `results/eval.json` and `results/index.json` the console loads, by [`scripts/charts.py`](https://github.com/Samrudh2006/beaconhunter/blob/main/scripts/charts.py), so a number cannot change in the table without changing in the picture.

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

## Comparison with RITA

RITA v5 is the established open-source beacon detector. Its Go binary ingests captures into MongoDB, which this build environment cannot run, so [`docs/COMPARISON.md`](https://github.com/Samrudh2006/beaconhunter/blob/main/docs/COMPARISON.md) uses a line-by-line port of `analysis/beacons.go` (commit `bf1a126`) validated against RITA's own timestamp-score test vectors.

On the same 27 captures, at RITA's `base` threshold of 50:

One row is measured here. The other two are a port of RITA's arithmetic and a
statement of what could not be run, and the table says which is which.

| what was run | C2 endpoints | captures | flows counted false | precision | recall |
|---|---:|---:|---:|---:|---:|
| RITA v5 binary (`bf1a126`) | **not run in this environment** | - | - | - | - |
| RITA v5 scoring (port) | 4 / 22 | 4 / 17 | 272 | 0.014 | 0.182 |
| BeaconHunter | 22 / 22 | 17 / 17 | 2 unlabelled, 0 on label-asserted benign traffic | 0.815 | 1.000 |

The 4 of 22 in that table is not RITA's score: it is what our reimplementation of RITA's scoring rule produces on these captures, and reading it as the tool's result would be a five-fold claim about someone else's product on the strength of our code. The lack most likely to move it is RITA's six-hour collection window, which the port does not implement - a real deployment would dilute a four-minute beacon inside six hours and most likely score fewer pairs, while RITA's whitelists would raise its precision on the scan captures without changing its endpoint count.

The binary cannot run here: it is a Go program that imports captures into MongoDB,
and this box has no root, no MongoDB and no Zeek or Suricata. [`docs/COMPARISON.md`](https://github.com/Samrudh2006/beaconhunter/blob/main/docs/COMPARISON.md) gives the commands to run it on a host that has them, marked unverified here, because a reader who copies commands that were never run learns the comparison was not real.

The port has no whitelists, requires four connections per host pair and assumes six hours of data. That is why it misses the single-connection beacons and flags scanners on the week-long server captures. These numbers are not a verdict on RITA in its intended deployment; the caveats are spelled out in that document.

## Limits

- **It carries no ATT&CK mapping, on purpose.** BeaconHunter detects behaviour - periodicity, session shape, DNS tunnel structure, TLS fingerprints - and each detector is measured as a family. Putting a technique id on a detector would attach a T-number to a claim the code cannot support: a beacon score says nothing about which technique the implant implements. The families and their numbers are in `results/eval.json`; the ATT&CK mapping, including what is deliberately not covered, is LogHawk's.
- **The throughput figure is a property of the machine, not only of the tool.** It is the median of three runs on one vCPU of an AMD EPYC 9654, with the page cache warmed by reading every capture once first, and it is not a comparison to another tool's number taken on other hardware: the same corpus on a cold cache measured 29.15 s against 19.34 s warm, so a reader reproducing it on a different box should expect to measure the box as well as the code.
- **On captures it was not tuned on, it finds 3 of 15 published labels.** Five Malware Traffic Analysis captures published after the corpus was frozen carry fifteen named C2 hosts or addresses between them; at the published cutoffs the tool finds three of them, and one capture that scored 1 of 2 when it was first measured scores 2 of 2 now. That is the honest ceiling of timing and session structure on one-shot delivery over shared CDN addresses, it is published in [`docs/EXTERNAL.md`](https://github.com/Samrudh2006/beaconhunter/blob/main/docs/EXTERNAL.md) rather than folded into the corpus numbers, and every label with its closest score is in [`results/external.json`](https://github.com/Samrudh2006/beaconhunter/blob/main/results/external.json).
- **Interactive C2 is not a beacon.** When an operator is typing, the traffic is bursty and periodic scoring is the wrong tool: 12 of the 23 labelled endpoints are caught by the session detector alone, 6 by both detectors and 5 by the beacon detector alone, with none left undetected after the slow-beat rule. The rest is out of scope, and this corpus holds no capture of a human-driven shell to measure that boundary against - the boundary is a statement, not a measurement.
- **Short polls are caught by the session detector, not the beacon detector.** DowntheDRAIN's requests are 0.5 s apart inside a burst and minutes apart between bursts, so the beacon detector measures no schedule: 20.6 against its cutoff of 55. The session detector catches that endpoint at 55.0 against its cutoff of 50, in both DowntheDRAIN captures, because every check-in is an HTTP request addressed to an IP literal - the committed result records a GET to `83.141.88.113:8133`. An implant that polled a host name on a short schedule would still be missed, and this corpus has no example to measure that against.
- **The telemetry discount costs a known detection.** A labelled C2 on Google Cloud (AS396982) in the 2024-06-17 capture scores 68.0 with no discount and 36.2 with it, against a cutoff of 55: the discount is the only reason that endpoint is missed. It is one endpoint out of nineteen, and it is stated here rather than treated as a tuning choice with no price.
- **The new facts are worth five points of margin on two hosts.** Two bare-IP download hosts in the corpus reach 45 against the session cutoff of 50; the direction test is what keeps them out, and a download host that also uploaded half the session would look like a check-in.
- **QUIC has no fingerprint here.** Its handshake is encrypted; the tool reads the header and scores the flow on timing only, and the corpus has no QUIC-based C2 to measure against.
- **DTLS is not parsed.** A DTLS ClientHello is not fingerprinted, and its flow is only scored if it looks periodic.
- **JA3 is fragile on its own.** Chrome permutes TLS extension order per connection, so one browser yields many JA3s: 20 distinct values in the 5.3-hour NetSupport capture, from 161 ClientHellos. JA4, which sorts the lists before hashing, gives 9 for the same traffic, and the Chrome 1.3 hello lands on `t13d1516h2_8daaf6152771_d8a2da3f94cd`, the fingerprint published as the JA4 example. Both are computed and shown; JA3 stays because abuse.ch's blocklist is keyed by it, and the server side gets JA3S. **JA4S, the server side of JA4, is computed from every ServerHello** in the shape FoxIO specifies: `<transport><version><extension count><ALPN>_<cipher>_<extension hash>`, where the cipher is written out rather than hashed because a server selects one, and the extension list is hashed in the order the server sent it rather than sorted, because that order is what tells one server build from another. It is checked against FoxIO's own vector - `t120200_c030_5fbb12310400` from their `https-connect.pcap`, committed byte-for-byte in `tests/fixtures/` - by `scripts/check_ja4s_vector.py`, which also holds the empty-extension sentinel (`000000000000`, exercised by a real capture with no extensions in it). What it does not cover: a ServerHello whose ALPN value is not shaped as RFC 7301 says gets the `00` ALPN code, where the reference tooling may read those bytes differently, and JA4S over QUIC and DTLS is not computed - the transport character is always `t`, because the engine reads TLS over TCP. JA4 inside QUIC and DTLS is not implemented either. **JA4H, the HTTP client fingerprint, is computed from every request** in the shape the specification gives: method code, HTTP version, whether a Cookie and a Referer came with it, the header count and the Accept-Language, then three hashes - the header names in the order the client wrote them, the sorted cookie names and the sorted pairs. It is checked against FoxIO's published value `co10nn010000_b8bcd45ac095_000000000000_000000000000` from their `https-connect.pcap`, the same committed fixture, by `scripts/check_ja4h_vector.py`, which also holds the empty-header hash, the unknown-method code and the language rule. What it does not cover: a request whose header block is longer than the parser's cap, or still arriving in the payload, produces no fingerprint rather than a partial one, and the guard does not take a side on the raw form, where the specification's two-underscore rule and the published vector file's one underscore differ.
- **One JA3 can hide several JA4s, and the first version of this did.** JA3 hashes the cipher and extension lists but not ALPN, the supported versions or the signature algorithms; JA4 hashes all of them. Counting JA4s per JA3 therefore dropped some: the DowntheDRAIN capture has 3 distinct JA4s behind 2 JA3s, and the 2026-01-22 Remcos capture has 8 behind 40. JA4s are now counted in their own table, in `results/quic.json` under `ja4_distinct`.
- **Encrypted DNS defeats the tunnel heuristics, and so does DNS over TCP.** The DNS module reads UDP port 53 and nothing else: DoT on 853, DoH on 443 and a DNS message carried over TCP on the classic port are all invisible to it.
- **Suppression is a trade-off.** A C2 behind a popular CDN SNI is discounted, and a hyperscaler address is discounted only when the name the client asked for is the platform's own: a Cloudflare address alone is shared by thousands of names and says nothing about the peer. The reasons field always shows the discount, so nothing is dropped silently.
- **Server-side captures need care.** Beaconing is outbound behaviour; the tool detects the monitored host (private-space clients, or the most-contacted server in a server-side capture) and only scores flows leaving it, so inbound scans are not scored as beacons.
- **The corpus is small.** 27 captures, 22 labelled endpoints. These numbers are a measurement, not a benchmark.
- **The console was tested against its endpoints, which is not the same as testing what a person sees.** The case panel sent its own word for a decision, `fp` or `assigned`, to `/api/cases/mark`, which speaks the store's states, `benign` and `triaged`. The store refused, the request is fire-and-forget so the browser swallowed the 400, and the panel drew a case that had been written nowhere. Every HTTP test passed throughout, because those tests call the API with the store's own words: they asserted the shape the code produces, not the state an analyst ends up in. The statuses are mapped in one place now, and the panel was verified by driving it, in a headless browser against a live `beaconhunter serve --cases`: an FP decision typed into the Sessions tab came back as FALSE POSITIVE with its reason in the drawer, and the JSON file on disk held one case with `state: benign` and one endpoint-scoped suppression. Same lesson as the ticket render and the YAML above: reading back the part you looked at is not reading back the output.
- **The browser engine is the same code, not a port.** It runs under Pyodide and is roughly an order of magnitude slower than the native CLI; an 8 KB capture takes a few seconds including engine start-up, and very large captures are limited by tab memory.


**How each of these is checked.** A limit that nobody tests is a sentence, so each one names the thing that
makes it true. `scripts/check_limits_backed.py` fails if a name here stops existing, and prints how many are
held and how many are still stated as gaps.

| Limit | Held by |
|---|---|
| No ATT&CK mapping, on purpose | `test_every_covered_row_cites_a_function_that_exists` and `test_a_gap_must_say_what_it_would_take` - a technique id must cite a function that exists, and a gap must say what it would take |
| The throughput figure is a property of the machine, not only of the tool | `scripts/bench.py` and `scripts/check_throughput.py` - the figure is the median of three runs on a named CPU with the page cache warmed, the bench records the commit it measured and the guard refuses when a module the bench times has changed since, and the same corpus on a cold cache measured 29.15 s against 19.34 s warm. Each host record carries a calibration loop so a reader can place their own machine against it |
| 3 of 15 published labels outside the corpus | `scripts/external_check.py` - the measurement, with every label and its closest score in `results/external.json`; a world claim, dated 2026-12-30 rather than tested |
| Interactive C2 is not a beacon | `tests/test_interactive_c2.py` - the 23 labelled endpoints split 12 session-only, 6 both, 4 beacon-only and 1 neither, recomputed from results/eval.json; the DowntheDrain endpoint is one of the session-only ones. The scope boundary stays a statement: this corpus has no capture of a human-driven shell |
| Short polls are caught by the session detector, not the beacon detector | `tests/test_short_polls.py` - the beacon score 45.7 under its cutoff of 55, the session score 55.0 over its cutoff of 50, the check-in addressed by IP literal, and the same endpoint caught in both DowntheDrain captures. The half that stays unmeasured is the host-name short poll: no capture in this corpus has one, and inventing one would test the fixture rather than the corpus |
| The telemetry discount costs a known detection | `scripts/measure_telemetry_gate.py` - 68.0 against 36.2 on AS396982, recomputed from the capture |
| The new facts are worth five points of margin on two hosts | `scripts/measure_direction_margin.py` and `tests/test_direction_margin.py` - measured rather than asserted: two bare-IP download hosts, three rows, each at 45.0 against the cutoff of 50, each reaching 60.0 if it had sent half the session's bytes. The direction term is worth 20 points and earning it loses the 5-point download term, so the net is 15 - both numbers are in results/direction_margin.json so the page's story reconciles with the code |
| QUIC has no fingerprint here | `test_the_header_reader_returns_no_fingerprint`, `test_the_quic_block_in_a_result_carries_no_fingerprint` and `test_no_quic_flow_row_is_fingerprinted` - the header reader has no fingerprint field, no committed result's QUIC block carries one, and every QUIC flow row is free of ja3 and ja4 |
| DTLS is not parsed | `test_a_dtls_client_hello_produces_no_fingerprint`, `test_the_same_message_in_a_tls_record_does_parse` and `test_no_committed_result_carries_a_dtls_block` - a DTLS record must yield no fingerprint, the same handshake inside a TLS record must parse, so the first result means something, and no committed result claims a DTLS parse |
| JA3 is fragile on its own | `test_the_five_hour_netsupport_capture_has_the_numbers_the_page_states` and `test_the_page_states_those_numbers` - the 161 ClientHellos, 20 JA3s and 9 JA4s recomputed from the committed capture rather than quoted, and the page required to still say them |
| One JA3 can hide several JA4s | `test_downthedrain_has_three_ja4s_behind_two_ja3s`, `test_the_remcos_capture_has_eight_ja4s_behind_forty_ja3s`, `test_the_ja4_table_is_its_own_table_and_not_a_column_of_ja3` and `test_every_row_matches_the_capture_it_summarises` - the counts recomputed from results/quic.json and required to equal what each capture file counted, so a summary that was typed rather than derived fails |
| Encrypted DNS defeats the tunnel heuristics, and so does DNS over TCP | `test_the_same_queries_on_port_53_are_a_tunnel`, `test_the_same_queries_on_853_are_not_seen`, `test_the_same_queries_on_443_are_not_seen` and `test_dns_over_tcp_on_53_is_not_seen_either` - the same thirty tunnel-shaped queries score 71.6 as a tunnel on UDP 53 and produce no parsed query at all on 853, on 443 or over TCP on 53 |
| Suppression is a trade-off | `test_an_unlisted_destination_records_no_discount` and `test_the_discount_reason_travels_with_the_result` - no discount without a reason, and the reason travels in the finding |
| Server-side captures need care | `test_a_private_client_beaconing_is_scored`, `test_the_same_traffic_seen_from_the_server_is_not_scored` and `test_the_flows_are_still_read_in_the_server_side_capture` - twenty check-ins every 60s score 70.3 with the private client as the monitored host, and the same traffic from a public client leaves the server as the endpoint with no beacon scored while all 120 packets are still read |
| The corpus is small | `scripts/check_page.py` - the capture and endpoint counts on the page against `results/eval.json` |
| The console was tested against its endpoints, which is not the same as what a person sees | `scripts/check_route.py` and `scripts/check_declared_console.py` - the console driven in a browser, not called as an API |
| The browser engine is the same code, not a port | `test_every_console_file_is_byte_identical_in_the_build` and `test_the_manifest_hashes_the_bytes_it_serves` - the console's scripts and stylesheet compared byte for byte against the ones the CLI serves, and both digests in the demo's manifest recomputed from the committed bytes |

This proves a named test exists, not that it asserts anything: naming the narrowest test is a human step on every row. A row marked untested is a limit with no test yet, said out loud rather than given a name that happens to exist.

## Layout

```
beaconhunter/     pcap, packet, flows, http, beacon, session, dnstunnel, tls, ja4, quic, analyze, evaluate
web/              the console, the Pyodide worker and the stdlib server
data/             the two intel tables every published number was measured with, committed
results/          eval.json, holdout.json, bench.json, index.json, one JSON per capture
scripts/          eval, bench, holdout, charts, and the guards that keep the README honest
docs/             the page, METHOD.md, FALSE-POSITIVES.md, EXTERNAL.md, COMPARISON.md, DEVELOPMENT.md
tests/            unit, regression and the corpus gate
```

## Roadmap

- JA4 for QUIC and DTLS hellos, which needs the Initial packet decryption the header reader stops short of.
- Suricata `eve.json` input, so the detector can also run on IDS output rather than packets or Zeek flows.
- A larger corpus with per-family breakdowns, and a held-out set that is not used for tuning.
- A native connector for a named case system (TheHive, Jira). The plain webhook shipped - `beaconhunter ticket --webhook URL` posts the same JSON the file holds - but a connector that speaks a system's own API needs that system to test against, and none runs here.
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
