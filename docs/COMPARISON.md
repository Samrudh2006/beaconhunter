# Comparison with RITA v5's beacon scoring

RITA (Real Intelligence Threat Analytics) is the established open-source tool
for this problem, so the honest question is not "does BeaconHunter work" but
"how does it compare with what analysts already use".

## Why this is a port, not the RITA binary

RITA v5 is a Go program that imports captures into MongoDB and analyses them
there. In the environment this project was built in there is no root, no
MongoDB, and no Zeek or Suricata; `go install github.com/activecm/rita/v5@latest`
would produce a binary that cannot ingest a pcap without a database to write
to. Rather than fake a run, the beacon scorer was ported line by line and
validated against RITA's own unit-test vectors.

- Source: `activecm/rita`, `analysis/beacons.go`, branch `main`, commit
  `bf1a12609b1d693fd0bef95061535d72f8d0203d` (2026-11-17), plus the defaults in
  `default_config.hjson`.
- Port: [`comparison/rita_port.py`](../comparison/rita_port.py). Bowley
  skewness, median absolute deviation, distinct counts, 24-bin connection
  histogram, frequency-count binning, coefficient-of-variation score, bimodal
  fit score, duration score, and the 0.25/0.25/0.25/0.25 weighted total.
- Validation: RITA's `TestGetTimestampScore` vectors reproduce exactly
  (`1,2,…,10` → 1.0; perfect 60 s intervals → 1.0; 98–102 s intervals → 0.995),
  and the weighted total is scaled to the 0–100 range RITA's documented
  thresholds (50 / 70 / 90) assume.
- Not validated against golden vectors: the histogram and duration subscores.
  They are a line-by-line port, but RITA's test fixtures for those are large
  and were not transcribed.

Reproduce:

```bash
python3 -m comparison.run --captures captures --out comparison/results.json
```

## Method

Identical inputs to BeaconHunter's evaluation: the same 24 captures, the same
labels from each capture's publisher, the same benign captures.

The unit is RITA's: one `(source, destination)` host pair, fed one timestamp
and one client-byte count per connection, with the capture's own time span as
the dataset window. A pair is flagged at RITA's `base` threshold of 50. A
labelled C2 endpoint counts as detected when a flagged pair's destination is
that IP.

## Results

| tool | threshold | C2 endpoints found | captures hit | false positives | precision | recall |
|---|---:|---:|---:|---:|---:|---:|
| RITA v5 scoring (port) | 50 (base) | 4 / 22 | 4 / 17 | 272 | **0.014** | **0.182** |
| BeaconHunter (beacons + sessions) | 55 / 50 | 21 / 22 | 16 / 17 | 11 | **0.656** | **0.955** |

Per capture, where the two disagree:

| capture | RITA port | BeaconHunter | why |
|---|---|---|---|
| NetSupport + unidentified RAT (2026-05-27) | found `89.110.110.119` | found `89.110.110.119` and `185.163.47.217` | both see the multi-connection RAT; BeaconHunter also scores the second C2 |
| DowntheDRAIN (2026-12-01) | found `83.141.88.113` | missed | RITA's connection-count model fits the repeated HTTP POSTs; BeaconHunter's beacon detector needs a fixed interval and its session detector needs more packets per flow |
| XWorm, Remcos 08-06, CNCmachineRMS, MeshAgent | missed | found | these are single long-lived connections; RITA requires ≥ 4 connections per pair before it scores anything, BeaconHunter scores packets inside one connection |
| week-long web-server scans (2026-11-25, 12-04) | 111 and 113 pairs flagged | 0 | RITA has no notion of a monitored host and flags inbound scanners as beacons; BeaconHunter only scores outbound flows from the detected host and penalises destinations contacted on many ports |

## What this comparison does and does not show

- It shows BeaconHunter is better suited to **short, single-connection C2
  captures** — which is what most public malware-traffic samples are — and
  that a pure periodicity score over host pairs is noisy on server-side
  traffic unless it is scoped to a monitored host.
- It does **not** show BeaconHunter is a better product than RITA. The port
  lacks RITA's whitelisting, internal-IP filtering, long collection windows
  and its UI; those are exactly the controls that would remove most of the
  232 false positives on the scan captures. A RITA deployment over weeks of
  internal traffic is a different measurement from this one.
- It does **not** validate the histogram or duration subscores against RITA's
  own fixtures; only the timestamp subscore is proven equal to RITA's tests.
- RITA's model assumes repeated connections and at least six hours of data.
  Judging it on 4–30 minute infection captures is a fair test of *this*
  corpus, not a fair test of RITA in its intended deployment.
