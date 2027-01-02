# Comparison with RITA v5's beacon scoring

RITA (Real Intelligence Threat Analytics) is the established open-source tool
for this problem, so the honest question is not "does BeaconHunter work" but
"how does it compare with what analysts already use".

## Why this is a port, not the RITA binary

RITA v5 is a Go program that imports captures into MongoDB and analyses them
there (RITA v5 at `bf1a126`, 2026-11-17). In this build environment - checked
2026-12-29 - there is no root, no MongoDB, and no Zeek or Suricata; `go install github.com/activecm/rita/v5@latest`
would produce a binary that cannot ingest a pcap without a database to write
to. Rather than fake a run, the beacon scorer was ported line by line and
validated against RITA's own unit-test vectors (v5 at `bf1a126`, 2026-11-17;
the 24 vectors re-run on every CI run).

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
- Validated against RITA's own fixtures, all of them:
  [`comparison/rita_vectors.json`](../comparison/rita_vectors.json) transcribes
  every case from `TestGetDurationScore` and `TestGetHistogramScore` at the
  commit above - 13 duration cases and 11 histogram cases - and the port
  reproduces **24 of 24** exactly, including the cases that expect an error.
  Getting there needed two fixes, both found by the vectors rather than by
  reading the Go: the port hardcoded RITA's settings, so it could not be told
  about a `beacon_time_span` of 5, 8 or 10 hours or a threshold below one, and
  both functions now take them as parameters defaulting to RITA's own values;
  and RITA refuses bimodal analysis below three hours of data, which the port
  did not, so on RITA's own vector for that case it scored 1.0 where RITA scores
  0. [`tests/test_rita_vectors.py`](../tests/test_rita_vectors.py) runs all 24 on
  every run.

Reproduce:

```bash
python3 -m comparison.run --captures captures --out comparison/results.json
```

## Method

Identical inputs to BeaconHunter's evaluation: the same 24 captures, the same
labels from each capture's publisher, the same benign captures.

The unit is RITA's (v5 at `bf1a126`, 2026-11-17): one `(source, destination)` host pair, fed one timestamp
and one client-byte count per connection, with the capture's own time span as
the dataset window. A pair is flagged at RITA's `base` threshold of 50. A
labelled C2 endpoint counts as detected when a flagged pair's destination is
that IP.

## Results

One row is measured. The other says what could not be measured here, which is not
the same as a result and is not printed as one.

| what was run | threshold | C2 endpoints found | captures hit | flows counted false | precision | recall |
|---|---:|---:|---:|---:|---:|---:|
| **RITA v5 binary** (`activecm/rita` at `bf1a126`) | 50 (base) | **not run in this environment** | - | - | - | - |
| RITA v5 scoring, ported line by line into Python (`bf1a126`) | 50 (base) | 4 / 22 | 4 / 17 | 272 | **0.014** | **0.182** |
| **BeaconHunter (beacons + sessions)** | 55 / 50 | 22 / 22 | 17 / 17 | 2 unlabelled, 0 on label-asserted benign traffic | **0.815** | **1.000** |

Why the binary is not in the table: RITA v5 is a Go program that imports captures
into MongoDB and analyses them there. This build environment has no root, no
MongoDB and no Zeek or Suricata, and `go install` would produce a binary that
cannot ingest a pcap without a database to write to. The commands to run it on a
host that has them are below, and they are **unverified here** - they are written
from RITA's documented interface, not from a successful run on this box, and this
document says so rather than presenting untested commands as a recipe.

**The port's number is not RITA's score.** It is what our reimplementation of
RITA's scoring rule produces on these captures, and reading 4 of 22 endpoints as
RITA's result would be a five-fold claim about someone else's tool on the strength
of our own code. What would turn it into RITA's number is a run of the binary on a
host with MongoDB, which is what the commands below are for.

Which of the port's lacks is most likely to move that number, and in which
direction: **the six-hour collection window**. RITA scores a dataset as one window
and takes `beacon_time_span` from its config; the port uses the capture's own span,
which on these 4-to-30-minute infection captures is much shorter. A real RITA
deployment over six hours would dilute a beacon that fires for four minutes - the
skewness and histogram terms would see a mostly empty window - so the most likely
direction is *fewer* pairs scored on the short captures, not more. The whitelists
and the internal-IP filter push the other way and only on the other side of the
table: they remove false positives, so they would raise the binary's precision on
the week-long scan captures and leave its endpoint count alone. Neither of those
explains the endpoint gap, which is why the window is the one named.

The port is the substitute and it is labelled as one: it reproduces RITA's own
`TestGetTimestampScore`, `TestGetDurationScore` and `TestGetHistogramScore`
vectors, 24 of 24, at `bf1a126`. It is RITA's beacon arithmetic, not RITA's
product: no whitelists, no internal-IP filtering, no long collection window and
no UI, which is why it flags 272 pairs on the week-long server captures.

## Running RITA yourself

On a host with Go, MongoDB and a database RITA can write to:

```bash
# 1. MongoDB, as RITA v5 expects it (root, or a user that can write the RITA db).
sudo apt-get install -y mongodb-org
sudo systemctl start mongod

# 2. RITA at the commit this repository ported, so the comparison is the same code.
git clone https://github.com/activecm/rita /tmp/rita
cd /tmp/rita
git checkout bf1a12609b1d693fd0bef95061535d72f8d0203d
make install

# 3. One dataset per capture. RITA scores a collection as one window, so importing
#    all 24 captures into one database would compare a corpus against a corpus;
#    the corpus here is 24 separate analyses, and this is the same shape.
for pcap in /tmp/corpus/*.pcap; do
  name=$(basename "$pcap" .pcap)
  rita import --config /etc/rita/config.yaml "$pcap" "$name"
done

# 4. Beacons at the base threshold, as JSON, one file per capture.
mkdir -p /tmp/rita-out
for db in $(rita list 2>/dev/null | awk '{print $1}'); do
  rita show-beacons "$db" -o json > "/tmp/rita-out/$db.json"
done

# 5. The comparison shape: flagged destination, score, and whether the capture's
#    label names that destination. results/eval.json is our side of the same table.
jq -r '.data[] | select(.score >= 50) | [.src, .dst, .score] | @tsv' /tmp/rita-out/*.json \
  | while IFS=$'\t' read -r src dst score; do
      printf '%s\t%s\t%s\n' "$dst" "$score" "$(jq -r --arg ip "$dst" \
        '[.captures[].c2[]?.ip] | index($ip) != null' data/manifest.json)"
    done
```

The number to compare is the one this document already publishes for the port, and
the rule for counting it is RITA's own: a labelled C2 endpoint counts as found when
a flagged pair's destination is that IP, at `base` (50). If the binary's list and
the port's list disagree on a capture, that capture's row in the per-capture table
below is the place to say so - and it is a finding about the port, which is the
thing this repository ships.

Per capture, where the two disagree. Every row names its captures in a comment the
guard reads, every address in a cell is one that tool matched as a labelled C2, and
`scripts/check_comparison_table.py` fails when a row and the results stop agreeing or
when a capture where exactly one tool found the C2 has no row at all.

| capture | RITA port | BeaconHunter | why |
|---|---|---|---|
| NetSupport + unidentified RAT (2026-05-27) <!-- captures: mta-2026-05-27-netsupport --> | found `89.110.110.119`, flagged 2 pairs, 1 of them benign | found `89.110.110.119` at 72.4 and `185.163.47.217` at 80.0 | both see the multi-connection RAT; BeaconHunter also scores the second C2 |
| DowntheDRAIN (2026-12-01, 2026-12-10) <!-- captures: mta-2026-12-01-downthedrain, mta-2026-12-10-downthedrain --> | found `83.141.88.113` on both | found `83.141.88.113` on both, as a sustained session - 55.0 on 97 packets over 4m46s, 90.0 on the second capture | the same endpoint reached by different arithmetic: RITA on repeated connections, BeaconHunter on session shape. BeaconHunter's beacon detector alone scores it below the cutoff, because the POSTs are not on a fixed interval |
| Remcos (01-22, 03-12, 08-06), njRAT, GhostWeaver, NetSupport (05-22, 11-16), two rats, XWorm, MeshAgent, CNCmachineRMS (09-30, 11-12), SmartApeSG <!-- captures: mta-2026-01-22-remcos, mta-2026-03-12-remcos, mta-2026-08-06-remcos, mta-2026-01-29-njrat, mta-2026-02-02-ghostweaver, mta-2026-05-22-netsupport, mta-2026-11-16-netsupport, mta-2026-08-12-two-rats, mta-2026-09-08-xworm, mta-2026-09-15-meshagent, mta-2026-09-30-cncmachinerms, mta-2026-11-12-cncmachinerms, mta-2026-12-09-smartapesg --> | missed all thirteen | found the labelled C2 in all thirteen | these are short captures built on a single long-lived connection; RITA needs at least four connections per pair before it scores anything, and BeaconHunter scores the packets inside one connection |
| Matanbuchus (2024-06-17) <!-- captures: mta-2024-06-17-matanbuchus --> | found `34.130.217.52` | found the labelled C2, through the slow-beat rule: nine check-ins at a 184 s median and 0.1% jitter on a Google Cloud address with no name. Its other finding, 194.67.193.206 at 78.1, stays flagged and is written out in [`FALSE-POSITIVES.md`](FALSE-POSITIVES.md) | this capture is why the slow-beat rule exists: the shape tests could not score nine check-ins until that rule gave them a floor.
| week-long web-server scans (2026-11-25, 12-04) and the CIC-IDS2017 Wednesday prefix <!-- captures: mta-2026-11-25-web-server, mta-2026-12-04-web-server, cic-ids2017-wednesday-prefix --> | 111, 113 and 6 pairs flagged, none of them a labelled C2 | 0 findings on all three | RITA has no notion of a monitored host and flags inbound scanners as beacons; BeaconHunter only scores outbound flows from the detected host and penalises destinations contacted on many ports |

## What this comparison does and does not show

- It shows BeaconHunter is better suited to **short, single-connection C2
  captures** — which is what most public malware-traffic samples are — and
  that a pure periodicity score over host pairs is noisy on server-side
  traffic unless it is scoped to a monitored host.
- Our reading: it does **not** show BeaconHunter is a better product than RITA. The port
  lacks RITA's whitelisting, internal-IP filtering, long collection windows
  and its UI (RITA v5 at `bf1a126`, 2026-11-17); those are exactly the controls that would remove most of the
  232 false positives on the scan captures. A RITA deployment over weeks of
  internal traffic is a different measurement from this one. This is our
  reading, not a finding.
- The histogram and duration subscores are now proven equal to RITA's fixtures on
  all 24 vectors, after two fixes the vectors found: parameterising the settings
  the port had hardcoded, and adding RITA's three-hour floor on bimodal analysis.
  Both fixes are inert at RITA's defaults.
- RITA's model (v5 at `bf1a126`, 2026-11-17; the six hours is RITA's own
documented floor) assumes repeated connections and at least six hours of data.
  In our judgement, judging it on 4–30 minute infection captures is a fair
  test of *this* corpus, not a fair test of RITA in its intended deployment.
