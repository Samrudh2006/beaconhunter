# The three false positives, and what removing them would cost

The leave-one-capture-out run on the combined rule flags 18 of 18 labelled C2
endpoints with 3 false positives: precision 0.857, recall 1.000. This page is
about those three.

## What they are

| capture | destination | ASN | score | cutoff | evidence |
| --- | --- | --- | ---: | ---: | --- |
| mta-2026-05-27-netsupport | 104.208.203.89:443 | AS8075 Microsoft | 48.9 | 45 | 25 events over 73 min, median gap 245 s, jitter 0.1% |
| mta-2026-11-12-cncmachinerms | 104.208.203.88:443 | AS8075 Microsoft | 51.5 | 50 | 14 events over 46 min, median gap 245.1 s, 85% of gaps on a multiple of the median |
| mta-2026-11-16-netsupport | 52.123.128.14:443 (SNI ecs.office.com) | AS8075 Microsoft | 62.4 | 50 | 15 events over 4.1 h, median gap 300.3 s, jitter 0.0% |

All three are Microsoft. Two are the same /24 (104.208.203.0/24) and the third
names itself: `ecs.office.com`. They are telemetry, not command and control, and
they look like beacons because they are beacons - just Microsoft's.

## What the engine already does, and why it was not enough

BeaconHunter already discounts a destination on a telemetry ASN
(`beaconhunter/asn.py`, `TELEMETRY_ASNS`), and it only applies that discount when
the client named the destination and the name is popular, or when there is no name
at all. That rule is there so a C2 behind a shared CDN address is not excused as
if it were Microsoft's telemetry.

The discount is applied here and the findings still cross the cutoff, because the
periodicity evidence is genuinely strong: 245 s median gap with 0.1% jitter is a
beacon shape whatever the destination. A discount multiplies; it does not cap.

## What a hard rule would buy

Measured by `scripts/measure_telemetry_gate.py`, over the same 18 folds, dropping
any held-out finding whose destination ASN is in `TELEMETRY_ASNS`:

| rule | TP | FP | FN | precision | recall |
| --- | ---: | ---: | ---: | ---: | ---: |
| either detector, as shipped | 18 | 3 | 0 | 0.857 | 1.000 |
| with the telemetry gate | 18 | 0 | 0 | 1.000 | 1.000 |

Three findings dropped, all of them false positives, none of them a labelled
endpoint. Every labelled endpoint in the corpus is on a hosting provider
(VDSINA, MivoCloud, DigitalOcean, Eonix, one unrouted address), not on a
hyperscaler.

## Why it is not shipped

Because the corpus cannot price the risk. A real C2 hosted on Azure, Google Cloud
or AWS - and plenty are - would be dropped by that rule, and this corpus contains
no such case, so the measured 1.000/1.000 would be the number a reader saw for a
rule that fails exactly where hosting is cheapest.

What the measurement does say is narrower and still useful: on 18 captures of real
malware traffic, every false positive the combined rule produced came from one
network, and the existing discount is not strong enough to keep a 245-second
Microsoft beacon under the line. If that discount is to change, it should change
with a corpus that includes a hyperscaler-hosted C2 in it, and this page is the
reason that corpus is worth building.

`results/telemetry_gate.json` holds the measurement, including the dropped
findings and the ASN of every labelled endpoint; `scripts/measure_telemetry_gate.py --check`
fails when it stops matching the committed data.
