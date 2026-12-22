<p align="center"><img src="docs/logos/header.svg" width="880" alt="BeaconHunter - C2 beacon, session, DNS-tunnel and JA3 detection over real packet captures"></p>

# BeaconHunter

A C2 detection console for real packet captures: periodic beacons, sustained RAT sessions, DNS tunnelling and JA3, with the Python engine running in the browser.

[![tests](https://github.com/Samrudh2006/beaconhunter/actions/workflows/tests.yml/badge.svg)](https://github.com/Samrudh2006/beaconhunter/actions/workflows/tests.yml)
[![license](https://img.shields.io/badge/license-MIT-2dd4bf)](LICENSE)
[![python](https://img.shields.io/badge/python-3.9%2B-2dd4bf)](pyproject.toml)

**Live console:** https://samrudh2006.github.io/beaconhunter/ — drop a pcap on it and the real engine runs in that tab through Pyodide, in a Web Worker. The file is never uploaded anywhere.

**Write-up:** [Measuring C2 beacon detection on 18 captures, and whether the number survives](https://dev.to/dwivedula_samrudh_e8cad8d/beaconhunter-measuring-c2-beacon-detection-on-18-captures-then-checking-whether-the-number-48pg) - the leave-one-capture-out check, the two honest misses and the threshold sweep.
**Measured facts:** [what was measured, on what data, and how to reproduce it](https://samrudh2006.github.io/beaconhunter/facts.html) - also as [llms.txt](https://samrudh2006.github.io/beaconhunter/llms.txt).

![Console](docs/screenshots/console.png)

## Results

Measured on 18 public captures: 14 malware-traffic infections (each with its own published IOC write-up), 3 benign captures, 1 DNS tunnel capture. 1.80 M packets, 491 k flows, 669 MB, analysed in 11.3 seconds on one core (59 MB/s, 159 k packets/s, peak memory 400 MB). Most of that time is the two week-long web-server captures; a single infection capture of 20 to 70 MB is scored in under a third of a second. The timings come from [`scripts/bench.py`](scripts/bench.py) and are committed in [`results/bench.json`](results/bench.json).

| detector | threshold | true positives | false positives | precision | recall | captures hit |
|---|---:|---:|---:|---:|---:|---:|
| periodic beacons | 55 | 9 | 1 | **0.900** | 0.444 | 7 / 14 |
| sustained sessions | 50 | 12 | 2 | **0.857** | 0.611 | 10 / 14 |
| both detectors | – | 14 | 3 | **0.824** | **0.778** | 12 / 14 |
| DNS tunnelling | 50 | 1 | 0 | **1.000** | 1.000 | 1 / 1 |

![Precision and recall per detector](docs/charts/precision-recall.svg)

What exactly is counted: precision is per flagged finding; recall is per labelled C2 endpoint, so 14 of the 18 endpoints were flagged across 12 of the 14 malware captures. The three benign captures (a file download and two week-long web-server scan captures with 489 k flows between them) produced three false positives in total. Every row is reproducible from the committed per-capture JSON in [`results/`](results) and the labels in [`data/manifest.json`](data/manifest.json).

![Labelled C2 endpoints per capture](docs/charts/per-capture.svg)

Per-capture outcome, including the two honest misses:

| capture | duration | flows | C2 endpoints detected |
|---|---:|---:|---:|
| Remcos RAT (2026-01-22) | 4 min | 172 | 0 / 1 |
| njRAT + MassLogger (2026-01-29) | 7 min | 109 | 2 / 2 |
| GhostWeaver RAT (2026-02-02) | 5 min | 124 | 1 / 2 |
| Remcos RAT (2026-03-12) | 4 min | 44 | 1 / 1 |
| NetSupport RAT (2026-05-22) | 25 min | 190 | 2 / 2 |
| NetSupport RAT (2026-05-27) | 74 min | 245 | 2 / 2 |
| Remcos RAT (2026-08-06) | 31 min | 3 | 1 / 1 |
| two RATs (2026-08-12) | 10 min | 70 | 1 / 2 |
| XWorm (2026-09-08) | 5 min | 1 | 1 / 1 |
| RAT → MeshAgent (2026-09-15) | 8 min | 13 | 1 / 1 |
| CNCmachineRMS (2026-09-30) | 22 min | 13 | 1 / 1 |
| CNCmachineRMS (2026-11-12) | 50 min | 165 | 1 / 1 |
| NetSupport RAT (2026-11-16) | 5.3 h | 272 | 1 / 1 |
| DowntheDRAIN stealer (2026-12-01) | 12 min | 120 | 0 / 1 |
| file download, no C2 | 2 s | 6 | – |
| web-server scans (2026-11-25) | 7 days | 266 294 | – |
| web-server scans (2026-12-04) | 7 days | 223 183 | – |
| iodine DNS tunnel | 25 s | 1 | – |

The two misses are measurements, not bugs swept aside. DowntheDRAIN is measurably not beacon-shaped: 69 POSTs in 545 seconds, but they arrive in 16 bursts whose start-to-start gaps run from 6.6 to 78.4 seconds, and inside a burst the gaps are a few hundred milliseconds. Scored as a schedule that is noise at every scale, so neither detector claims it and it stays a miss. The other is one Remcos sample that opened a single 20-second connection instead of checking in on a schedule: one connection is not a pattern.

### Does the number survive a capture it has never seen?

The threshold was picked by looking at all 18 captures, which is tuning on the test set. [`scripts/holdout.py`](scripts/holdout.py) measures how much that flatters the result with leave-one-capture-out cross-validation: hold one capture out, choose the threshold that scores best on the other 17, then score the held-out capture with it, and repeat for every capture. Nothing is re-analysed, it reads the per-candidate scores already in [`results/eval.json`](results/eval.json), so the check is cheap enough to run in CI.

| detector | threshold picked per fold | tuned on all 18 captures | held out |
|---|---|---|---|
| periodic beacons | 55 in all 18 folds | 8 TP / 1 FP / 10 FN, precision 0.889, recall 0.444 | 8 TP / 1 FP / 10 FN, precision 0.889, recall 0.444 |
| sustained sessions | 50 in all 18 folds | 11 TP / 2 FP / 7 FN, precision 0.846, recall 0.611 | 11 TP / 2 FP / 7 FN, precision 0.846, recall 0.611 |

These rows count endpoints, so a host flagged on two ports counts once. That is why sessions reads 11 true positives and precision 0.846 here and 12 and 0.857 in the table above, where each flagged finding counts on its own: njRAT talks to one host on ports 7492 and 10042, and both findings are real. The endpoints found and the recall are the same in both places.

The tuning costs nothing measurable here: both detectors choose the same threshold whether or not they can see the capture they are about to score, and both held-out rows are identical to the published ones. That is a property of this corpus, not a promise about the next one, and it is the reason the sweep is published alongside the single number. Full per-fold output is in [`results/holdout.json`](results/holdout.json).

### Where it fails, by family

The same corpus grouped by the publisher's own family label, at the published thresholds.

| capture family | captures | C2 endpoints found by the beacon detector | found by either detector |
|---|---:|---:|---:|
| CNCmachineRMS RAT | 2 | 0 / 2 | 2 / 2 |
| DowntheDRAIN infostealer | 1 | 0 / 1 | 0 / 1 |
| GhostWeaver RAT / MintsLoader | 1 | 0 / 2 | 1 / 2 |
| NetSupport RAT | 1 | 1 / 1 | 1 / 1 |
| NetSupport RAT + unidentified RAT | 2 | 3 / 4 | 4 / 4 |
| Remcos RAT | 3 | 2 / 3 | 2 / 3 |
| XWorm | 1 | 1 / 1 | 1 / 1 |
| njRAT / MassLogger | 1 | 1 / 1 | 1 / 1 |
| RAT to MeshAgent | 1 | 0 / 1 | 1 / 1 |
| RAT with follow-up RAT | 1 | 0 / 2 | 1 / 2 |

The beacon detector is weak on families that do not hold a schedule: CNCmachineRMS keeps one long connection open instead of reconnecting, which the session detector catches, and DowntheDRAIN bursts 16 times in 9 minutes with start-to-start gaps from 6.6 to 78.4 seconds, which is not a schedule at any scale and which neither detector catches. GhostWeaver, the MeshAgent chain and the follow-up RAT each lose one endpoint to a single short connection. Remcos is the family the method fits best and it still misses one endpoint out of three.

### What it reads besides TCP

The corpus carries two kinds of traffic a TCP-only reader would have reported nothing about, and the tool now says what it found instead of showing an empty page.

**The server side.** Every flow that answers a ClientHello gets a JA3S fingerprint: the server's chosen version, cipher and extension list, which is one value per server configuration instead of one per connection. The 5.3-hour NetSupport capture yields 12 distinct JA3S values across 161 flows, so a host that keeps one server fingerprint while talking to many destinations is visible without any intel feed.

**QUIC.** 22 QUIC version 1 flows appear across 4 of the 18 captures (GhostWeaver, both SmartApeSG NetSupport captures, DowntheDRAIN), every one of them to a CDN address in the Akamai and Amazon ranges. The header is parsed: version, packet type, connection IDs, and the flow is scored for periodicity like any other flow. The handshake inside an Initial packet is encrypted with keys derived from the connection ID, so no TLS fingerprint is claimed for it, and the tool says that rather than leaving a blank. A UDP flow to a QUIC port that does not parse as QUIC raises a warning instead of being dropped quietly.

**What that measures and what it does not.** QUIC support is exercised on real traffic for identification and scoring, not for detection: none of the labelled C2 endpoints in this corpus used QUIC, so there is no QUIC detection number to report and none is claimed. DTLS is not parsed at all.

![Beacon threshold sweep](docs/charts/threshold-sweep.svg)

The sweep is the reason the beacon threshold sits at 55. At 55 the beacon detector flags 7 endpoints with 1 false positive. Dropping to 50 keeps the same 7 endpoints and adds two more false positives; dropping to 45 buys one extra endpoint for five more false positives. Going up to 60 loses a true positive without removing a false positive, and above 65 precision is perfect but recall keeps falling. The charts on this page and the pipeline diagram are drawn from the same `results/eval.json` and `results/index.json` the console loads, by [`scripts/charts.py`](scripts/charts.py), so a number cannot change in the table without changing in the picture.

![Console overview](docs/screenshots/overview.png)

![Case actions and ticket export](docs/screenshots/cases.png)

The case panel is real state, not a mockup: a false positive with its reason, a closed case, and per-finding ticket export (Markdown with the capture hash, the evidence lines and the analyst's decision).

## Comparison with RITA

RITA v5 is the established open-source beacon detector. Its Go binary ingests captures into MongoDB, which this build environment cannot run, so [`docs/COMPARISON.md`](docs/COMPARISON.md) uses a line-by-line port of `analysis/beacons.go` (commit `bf1a126`) validated against RITA's own timestamp-score test vectors.

On the same 18 captures, at RITA's `base` threshold of 50:

| tool | C2 endpoints | captures | false positives | precision | recall |
|---|---:|---:|---:|---:|---:|
| RITA v5 scoring (port) | 2 / 18 | 2 / 14 | 232 | 0.009 | 0.111 |
| BeaconHunter | 13 / 18 | 12 / 14 | 3 | 0.812 | 0.722 |

The port has no whitelists, requires four connections per host pair and assumes six hours of data. That is why it misses the single-connection beacons and flags scanners on the week-long server captures. RITA catches the DowntheDRAIN polling C2 that we miss. These numbers are not a verdict on RITA in its intended deployment; the caveats are spelled out in that document.

## What it does not do

- **Interactive C2 is not a beacon.** When an operator is typing, the traffic is bursty and periodic scoring is the wrong tool. The session detector covers some of it; the rest is out of scope.
- **Short polls are missed.** DowntheDRAIN's POSTs are 0.5 s apart inside a burst and hours apart between bursts, with no fixed cadence.
- **QUIC has no fingerprint here.** Its handshake is encrypted; the tool reads the header and scores the flow on timing only, and the corpus has no QUIC-based C2 to measure against.
- **DTLS is not parsed.** A DTLS ClientHello is not fingerprinted, and its flow is only scored if it looks periodic.
- **JA3 is fragile on its own.** Chrome permutes TLS extension order per connection, so one browser yields many JA3s: 20 distinct values in the 5.3-hour NetSupport capture, from 161 ClientHellos. JA4, which sorts the lists before hashing, gives 9 for the same traffic, and the Chrome 1.3 hello lands on `t13d1516h2_8daaf6152771_d8a2da3f94cd`, the fingerprint published as the JA4 example. Both are computed and shown; JA3 stays because abuse.ch's blocklist is keyed by it, and the server side gets JA3S. JA4 inside QUIC and DTLS is not implemented.
- **One JA3 can hide several JA4s, and the first version of this did.** JA3 hashes the cipher and extension lists but not ALPN, the supported versions or the signature algorithms; JA4 hashes all of them. Counting JA4s per JA3 therefore dropped some: the DowntheDRAIN capture has 3 distinct JA4s behind 2 JA3s, and the 2026-01-22 Remcos capture has 8 behind 40. JA4s are now counted in their own table, in `results/quic.json` under `ja4_distinct`.
- **Encrypted DNS defeats the tunnel heuristics.** The DNS module only sees classic port-53 traffic.
- **Suppression is a trade-off.** A C2 hosted on a hyperscaler ASN or behind a popular CDN SNI is discounted. The reasons field always shows the discount, so nothing is dropped silently.
- **Server-side captures need care.** Beaconing is outbound behaviour; the tool detects the monitored host (private-space clients, or the most-contacted server in a server-side capture) and only scores flows leaving it, so inbound scans are not scored as beacons.
- **The corpus is small.** 18 captures, 18 labelled endpoints. These numbers are a measurement, not a benchmark.
- **The browser engine is the same code, not a port.** It runs under Pyodide and is roughly an order of magnitude slower than the native CLI; an 8 KB capture takes a few seconds including engine start-up, and very large captures are limited by tab memory.

## Quickstart

```bash
pip install -e .
python -m beaconhunter fetch-captures
python -m beaconhunter analyze 2026-11-16-Unidentified-ClickFix-pushes-NetSupport-RAT.pcap --asn data/ip2asn-v4.tsv.gz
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
python -m beaconhunter fetch-intel
python -m beaconhunter fetch-captures
python -m beaconhunter eval
python -m beaconhunter analyze capture.pcap --asn data/ip2asn-v4.tsv.gz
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
```

`fetch-intel` pulls Tranco, the abuse.ch JA3 blocklist and the iptoasn table from their publishers; `fetch-captures` pulls the public pcaps, including the publisher's current zip password scheme. Nothing is re-hosted in this repository.

## Architecture

![Pipeline](docs/charts/pipeline.svg)

| module | job |
|---|---|
| `ja4.py` | JA4 client fingerprints, checked against the specification's worked examples |
| `quic.py` | QUIC long-header reader: version, packet type, connection IDs, and what stays encrypted |
| `pcap.py` | pcap and pcapng readers, both endiannesses, µs/ns timestamps, six link types |
| `packet.py` | Ethernet/VLAN/SLL/IPv4/IPv6/TCP/UDP decoding |
| `flows.py` | bidirectional flow table with per-direction timestamps, bytes and payload |
| `beacon.py` | beat coverage, robust jitter and CV, payload consistency, rarity, anomaly |
| `session.py` | sustained C2 session scoring for non-periodic traffic |
| `dnstunnel.py` | per-domain tunnel heuristics (unique ratio, label entropy, TXT share, rate) |
| `tls.py` | ClientHello parsing and JA3 |
| `asn.py` | optional iptoasn lookup and telemetry-ASN list |
| `analyze.py` | one-pass capture analysis, monitored-host detection, ranking |
| `evaluate.py` | labelled-corpus evaluation |
| `web/` | console (vanilla HTML/CSS/JS), Pyodide worker, stdlib server |

The scoring maths, every weight and every penalty are written out in [`docs/METHOD.md`](docs/METHOD.md).

## Roadmap

- JA4 for QUIC and DTLS hellos, which needs the Initial packet decryption the header reader stops short of.
- Zeek `conn.log` and Suricata `eve.json` input, so the detector can run on sensor output instead of pcaps.
- A larger corpus with per-family breakdowns, and a held-out set that is not used for tuning.
- Live capture mode with a rolling window, for use on a span port.
- Ticket export to a case system (TheHive or a plain webhook) instead of a Markdown file.

## Licence

MIT.
