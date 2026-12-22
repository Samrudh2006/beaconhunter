<p align="center"><img src="docs/logos/beaconhunter-mark.png" width="76" height="76" alt="BeaconHunter mark"></p>

# BeaconHunter

A C2 beacon detector for real packet captures. It scores periodic check-ins, sustained RAT sessions, DNS tunnelling and TLS fingerprints, and every number below is measured on public malware captures that ship with their own IOC write-ups.

**Live console:** https://samrudh2006.github.io/beaconhunter/ — drop a pcap on it and the real Python engine runs in your browser through Pyodide, in a Web Worker. The file never leaves the page.


![Dashboard](docs/screenshots/dashboard.png)

The detector is pure Python, standard library only: it parses pcap and pcapng itself, computes JA3 from ClientHellos, decodes DNS, and reconstructs flows. No Scapy, no tshark, no install step.

---

## Results on the test corpus

18 public captures, 1.80 M packets, 491 k flows, 552 MB. Labels come from each capture's publisher, never from this tool.

| detector | threshold | true positives | false positives | precision | recall | captures hit |
|---|---:|---:|---:|---:|---:|---:|
| periodic beacons | 55 | 7 | 1 | **0.875** | 0.389 | 7 / 14 |
| sustained sessions | 50 | 12 | 2 | **0.857** | 0.611 | 10 / 14 |
| both detectors | – | 13 | 3 | **0.812** | **0.722** | 12 / 14 |
| DNS tunnelling | 50 | 1 | 0 | **1.000** | 1.000 | 1 / 1 |

*Precision is counted per flagged finding; recall is counted per labelled C2 endpoint: 13 of the 18 endpoints were flagged, across 12 of the 14 malware captures.*
*The three benign captures (one file download, two week-long web-server scan captures with 489 k flows between them) produced three false positives in total.*
*The full corpus is analysed in about 12 seconds single-threaded (~150 k packets/s) on the machine this was built on.*

Reproduce all of it:

```bash
python3 -m beaconhunter fetch-intel          # Tranco, abuse.ch JA3, iptoasn tables
python3 -m beaconhunter fetch-captures       # public pcaps, unzipped from the publishers
python3 -m beaconhunter eval                 # writes results/eval.json + results/captures/*.json
```

Per-capture outcome:

| capture | duration | flows | C2 endpoints detected |
|---|---:|---:|---:|
| Remcos RAT (2026-01-22) | 4 min | 172 | 0 / 1 |
| njRAT + MassLogger (2026-01-29) | 7 min | 109 | 1 / 2 |
| GhostWeaver RAT (2026-02-02) | 5 min | 124 | 1 / 2 |
| Remcos RAT (2026-03-12) | 4 min | 44 | 1 / 1 |
| NetSupport RAT (2026-05-22) | 25 min | 190 | 1 / 2 |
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

The two missed captures are the honest limits of the method: DowntheDRAIN polls its C2 in short, user-driven HTTP bursts with no fixed interval, and one Remcos sample opened a single 20-second connection instead of checking in on a schedule. Neither produces a periodic pattern, and the tool says so instead of guessing.

---

## What it detects, and how

Everything is measured per flow; nothing is keyed to a malware family or a port.

**1. Periodic beacons** (`beaconhunter/beacon.py`)
For every outbound flow the client's packet timestamps are turned into inter-arrival gaps. The median gap is the candidate interval; each gap is then tested against integer multiples of it, so a missed check-in does not break the pattern. The score blends:

- *regularity*: on-beat gap fraction, median-absolute-deviation jitter, robust coefficient of variation
- *volume*: events and span relative to the interval (a 6-packet flow cannot be a beacon)
- *payload*: how constant the client payload sizes are
- *rarity*: how rarely this host talks to that destination
- *anomaly*: non-TLS on 443, TLS without SNI, non-standard port, JA3 blocklist hit

Sessions that reconnect on a schedule are scored separately by taking each flow's start time to the same destination and port, which catches RATs that dial out fresh every interval.

**2. Sustained C2 sessions** (`beaconhunter/session.py`)
Not all C2 is periodic. A single connection carrying thousands of small packets to a rare destination, speaking a non-TLS protocol on 443, is scored on its own axis so it cannot dilute the beacon ranking. This is what finds the CNCmachineRMS and MeshAgent captures.

**3. DNS tunnelling** (`beaconhunter/dnstunnel.py`)
Per client and registered domain: unique-subdomain ratio, mean label length, Shannon entropy of labels, query rate, TXT/NULL/CNAME share and maximum QNAME length. The iodine capture scores 76.7 with 222 queries for 222 unique names under `pirate.sea`.

**4. TLS fingerprints** (`beaconhunter/tls.py`)
JA3 is computed from the ClientHello (GREASE removed, same definition as salesforce/ja3) and matched against the abuse.ch SSLBL JA3 blocklist. The corpus produced no blocklist matches, so that path is wired and exercised but **not** proven by these numbers; JA3's instability under Chrome's extension randomisation is a known limitation, discussed below.

**Suppression that keeps precision honest.** Four signals down-rank periodic traffic that is not C2: destinations on hyperscaler telemetry networks (iptoasn table, AS8075/15169/16509/13335/20940/…), SNI domains in the Tranco top-100 k, LAN broadcast and multicast, and destinations contacted on five or more ports (scanner behaviour). Each discount is printed in the finding's reasons, so a suppressed hit is still visible.

---

## Quickstart

```bash
git clone https://github.com/Samrudh2006/beaconhunter && cd beaconhunter
python3 -m unittest discover -s tests          # 14 unit tests, no fixtures needed

python3 -m beaconhunter fetch-intel            # optional: Tranco, JA3, ASN tables
python3 -m beaconhunter fetch-captures         # optional: the public corpus

python3 -m beaconhunter analyze capture.pcap --asn data/ip2asn-v4.tsv.gz
python3 -m beaconhunter analyze capture.pcap --json out.json --markdown out.md
python3 -m beaconhunter serve                  # dashboard on http://127.0.0.1:8000
```

`analyze` prints a ranked table. `serve` gives the console locally; the published console runs the same engine client-side, so uploads are analysed on your machine.

Example output for the NetSupport capture:

```
2026-11-16-Unidentified-ClickFix-pushes-NetSupport-RAT.pcap  (5.3h, 30.0 MB, 30269 packets, 272 flows, 10.11.16.128)
  beacons
  score  client          server           port method    events interval  jitter tier   context
   91.6  10.11.16.128    93.152.209.36     443 single-flow    323     60.1    0.1% high
   62.4  10.11.16.128    52.123.128.14     443 reconnect     15    300.3    0.0% medium
  sustained sessions
   75.0  10.11.16.128    93.152.209.36     443     646 pkts      5.3h  port 443 carries a non-TLS protocol; host almost never talks …
```

The 91.6 hit is the NetSupport C2 named in the publisher's IOC list (`93.152.209.36:443`); it checks in every 60.1 seconds with 0.1 % jitter.

![CLI](docs/screenshots/cli.png)

![Beacon detail](docs/screenshots/beacon-detail.png)

---

## Corpus and labels

All captures are public and fetched from their publishers at run time; none are re-hosted here.

| source | what it gives |
|---|---|
| [malware-traffic-analysis.net](https://www.malware-traffic-analysis.net/) | 14 infection pcaps, each with a published IOC write-up naming the C2 host and port |
| [elastic/examples](https://github.com/elastic/examples/tree/master/Security%20Analytics/dns_tunnel_detection) | `dns-tunnel-iodine.pcap`, a real iodine tunnel |
| [Tranco](https://tranco-list.eu/) | top-100 k domain popularity, used only for the benign-service discount |
| [abuse.ch SSLBL](https://sslbl.abuse.ch/blacklist/) | JA3 fingerprint blocklist |
| [iptoasn](https://iptoasn.com/) | IPv4 → ASN table, used only for the telemetry-network discount |

Labels, ports and provenance for every capture live in [`data/manifest.json`](data/manifest.json). `beaconhunter eval` refuses to guess: it reads the manifest, analyses each file, and writes both the per-capture JSON and `results/eval.json`.

The 2026 captures use the publisher's current zip password scheme, documented on their about page; `fetch-captures` handles it.

---

## Comparison with RITA

RITA v5 is the established open-source beacon detector. Its Go binary ingests captures into MongoDB, which this build environment cannot run, so [docs/COMPARISON.md](docs/COMPARISON.md) uses a line-by-line port of `analysis/beacons.go` (commit `bf1a126`) validated against RITA's own timestamp-score test vectors.

On the same 18 captures, at RITA's `base` threshold of 50:

| tool | C2 endpoints | captures | false positives | precision | recall |
|---|---:|---:|---:|---:|---:|
| RITA v5 scoring (port) | 2 / 18 | 2 / 14 | 232 | 0.009 | 0.111 |
| BeaconHunter | 13 / 18 | 12 / 14 | 3 | 0.812 | 0.722 |

The port has no whitelists, requires four connections per host pair and assumes six hours of data, which is why it misses the single-connection beacons and flags scanners on the week-long server captures. Read the caveats in that document before quoting these numbers; they are not a verdict on RITA in its intended deployment.

## What this does not do

- **Interactive C2 is not a beacon.** If an operator is typing, the traffic is bursty and periodic scoring is the wrong tool. The session detector covers some of it; the rest is out of scope.
- **Short polls are missed.** DowntheDRAIN's HTTP POSTs are 0.5 s apart inside a burst and hours apart between bursts, with no fixed cadence.
- **JA3 is fragile.** Chrome permutes TLS extension order per connection, so one browser yields many JA3s (20 distinct values in one capture). A blocklist match is strong evidence; a *missing* match means nothing. JA4 or JA3S would be more stable and is the obvious next step.
- **Encrypted DNS defeats the tunnel heuristics.** The DNS module only sees classic port-53 traffic.
- **Suppression is a trade-off.** A C2 hosted on a hyperscaler ASN or behind a popular CDN SNI gets discounted. The reasons field always shows the discount, so nothing is silently dropped.
- **Server-side captures need care.** Beaconing is an outbound behaviour; the tool auto-detects the monitored host (private-space clients, or the most-contacted server in a server-side capture) and only scores flows leaving it. Inbound scans are therefore not scored as beacons.
- **The corpus is small.** 18 captures, 18 labelled endpoints. These numbers are a measurement, not a benchmark; a larger corpus would move them.
- **The in-browser engine is the same code, not a port.** It runs under Pyodide (CPython compiled to WebAssembly) and is roughly an order of magnitude slower than the native CLI; an 8 KB capture takes a few seconds including engine start-up, and very large captures are limited by tab memory.

---

## Repository layout

```
beaconhunter/
  pcap.py        pcap + pcapng readers (both endiannesses, µs/ns, 6 link types)
  packet.py      Ethernet/VLAN/SLL/IPv4/IPv6/TCP/UDP decoding
  flows.py       bidirectional flow table with per-direction timestamps and bytes
  tls.py         ClientHello parser + JA3
  dnsq.py        DNS message decoding, registered-domain and entropy helpers
  beacon.py      periodic scoring (beat coverage, jitter, robust CV, components)
  session.py     sustained C2 session scoring
  dnstunnel.py   per-domain tunnel heuristics
  asn.py         optional iptoasn lookup + telemetry ASN list
  analyze.py     one-pass capture analysis and ranking
  evaluate.py    labelled-corpus evaluation
  fetch.py       downloads captures and intel from the publishers
  cli.py         analyze / eval / serve / fetch-* commands
  web/           the dashboard (vanilla HTML/CSS/JS + stdlib server)
data/            manifest, Tranco top-100k, (downloaded) JA3 + ASN tables
results/         measured corpus output, including eval.json
tests/           14 unit tests for parsers and scoring
```

## Design notes

- **No dependencies.** The whole pipeline is stdlib, so a capture can be analysed on any machine with Python 3.9+ and nothing else.
- **Explainable scores.** Every finding carries its components (regularity, volume, payload, rarity, anomaly) and a list of human-readable reasons, including discounts.
- **Bounded memory.** Per-flow timestamp arrays are capped; 266 k-flow captures stay under a few hundred MB.
- **Honest evaluation.** The evaluation module only reads the manifest's labels. The tool's own scores never influence what counts as true.

## Licence

MIT.
