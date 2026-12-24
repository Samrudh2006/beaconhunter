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

## Why the existing discount did not hold them

The score is `100 x (weighted evidence)` multiplied by
`(1 - BENIGN_DISCOUNT x benign_evidence)` when the engine decides the destination
is telemetry. `BENIGN_DISCOUNT` is 0.45. Measured from the committed per-candidate
JSON (`results/telemetry_gate.json` -> `discount_analysis`):

| finding | raw evidence | discount applied | score | cutoff | discount that would clear it |
| --- | ---: | ---: | ---: | ---: | ---: |
| 104.208.203.89 | 79.2 | 0.85 | 48.9 | 45 | **0.508** |
| 104.208.203.88 | 83.4 | 0.85 | 51.5 | 50 | **0.471** |
| 52.123.128.14 (ecs.office.com) | 62.4 | **0.00** | 62.4 | 50 | never applied |

Two different defects, not one:

1. **The discount is too weak for a genuinely periodic telemetry beacon.** It
   applies (0.85) and the finding still crosses: the evidence is strong enough
   that 45% of it is not enough. A discount of 0.51 would clear both.
2. **The name guard blocks the platform's own name.** `telemetry_discount_applies`
   refuses the discount when the client named a destination and that name is not
   in the popularity list - a deliberate guard so a C2 behind a shared CDN address
   is not excused as Microsoft's telemetry. `ecs.office.com` is Microsoft's own
   service and is not in the list, so the guard fires against the case it was
   meant to allow.

Neither is fixed here, because both change scores and a score change needs a full
18-capture re-eval, and the captures are not committed. What is recorded is the
size of each fix: one number for the discount, one condition for the guard.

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
