# The false positives, and what removing them would cost

The leave-one-capture-out run on the combined rule flags 18 of 19 labelled C2
endpoints with 25 false positives: precision 0.419, recall 0.947. Every one of them
is on a real benign capture, described at the end of this page. The three false
positives and the one miss all come from the same capture, added on 24 December
2026 to test the telemetry discount, and that capture is described at the end of
this page. This page is
about those two, about the third one that used to be here and is gone, and about
what a hard telemetry rule would buy and cost.

## What they are

| capture | destination | ASN | score | cutoff | evidence |
| --- | --- | --- | ---: | ---: | --- |
| mta-2026-05-27-netsupport | 104.208.203.89:443 | AS8075 Microsoft | 48.9 | 45 | 25 events over 73 min, median gap 245 s, jitter 0.1% |
| mta-2026-11-12-cncmachinerms | 104.208.203.88:443 | AS8075 Microsoft | 51.5 | 50 | 14 events over 46 min, median gap 245.1 s, 85% of gaps on a multiple of the median |

Both are Microsoft, both on the same /24 (104.208.203.0/24), and neither name
appears anywhere in the capture: the ClientHello was not recorded, so there is no
SNI to read. They are telemetry, not command and control, and they look like
beacons because they are beacons - just Microsoft's.

## The third one, and the defect it exposed

The third false positive used to be `52.123.128.14:443` in
`mta-2026-11-16-netsupport`, score 62.4 against a cutoff of 50, with
`ecs.office.com` as its SNI. It is gone, and the reason it existed was a defect
in the engine rather than in the guard.

That finding is a **reconnect** beacon: nineteen connections to one address,
scored from their start times. The single-flow path computed benign evidence from
the name and the ASN and handed it to the scorer; the reconnect path handed the
scorer nothing at all, so a named telemetry endpoint was judged as if its address
were unidentified. The engine now computes that evidence in one function,
`analyze.benign_evidence_for`, and both paths call it.

Measured, not asserted: with the two paths on the same evidence the finding scores
34.3 instead of 62.4, and the held-out row moves from 18 TP / 3 FP to
18 TP / 2 FP with recall unchanged at 1.000. Seventeen beacon rows across the
corpus changed, all of them reconnect rows, and no labelled endpoint lost its
finding.

## The guard, and the case it now refuses

The discount is only honest when the name says the destination belongs to the
platform that owns the address. `analyze.telemetry_discount_applies` takes the
name and the platform, and requires the name's registered domain to be one the
platform actually uses (`asn.TELEMETRY_DOMAINS`). A name that belongs to someone
else is refused, which is the ClearFake case: a C2 that names itself and sits on
a shared Cloudflare address keeps its score. `tests/test_telemetry.py` holds that
case so a later loosening cannot quietly undo it.

What is *not* refused is a destination with no name at all. That was measured in
both directions before it was decided:

| rule for a nameless destination on a telemetry ASN | combined FP | the findings it creates |
| --- | ---: | --- |
| treat the address as the evidence (shipped) | 0 | none |
| refuse the discount | 3 | 104.208.203.90 (70.4), 104.208.203.89 (79.2), 104.208.203.88 (83.4) |

Refusing the discount for a flow whose ClientHello was never captured does not
make the tool stricter about C2; it turns three Windows telemetry endpoints into
70-to-83-point false positives at the shipped cutoff. So the absence of a name is
recorded as the evidence it is, in the finding's `benign_reasons`, and the
analyst can see that the discount rested on the address alone.

## What the engine still does not fix: the discount is too weak

The score is `100 x (weighted evidence)` multiplied by
`(1 - BENIGN_DISCOUNT x benign_evidence)` when the engine decides the destination
is telemetry. `BENIGN_DISCOUNT` is 0.45. Measured from the committed per-candidate
JSON (`results/telemetry_gate.json` -> `discount_analysis`):

| finding | raw evidence | discount applied | score | cutoff | discount that would clear it |
| --- | ---: | ---: | ---: | ---: | ---: |
| 104.208.203.89 | 79.2 | 0.85 | 48.9 | 45 | **0.508** |
| 104.208.203.88 | 83.4 | 0.85 | 51.5 | 50 | **0.471** |
| 52.123.128.14 (ecs.office.com) | 62.4 | 1.00 | 34.3 | 50 | 0.199 - no longer crosses |

One defect remains: **the discount is too weak for a genuinely periodic telemetry
beacon.** It applies at 0.85 and the finding still crosses, because 245 s median
gap with 0.1% jitter is a beacon shape whatever the destination, and a discount
multiplies rather than caps. A discount of 0.51 would clear both.

The discount has since been raised to 0.55 (BH-41), which clears both. It was
fitted on all 18 captures, so the held-out row is in-sample for this one
parameter; that is stated on the page and in the result rather than presented as
a clean held-out number. A split-half fit is the next measurement.

A stronger discount moves every telemetry finding in the
corpus, and the honest way to price it is the same corpus with a
hyperscaler-hosted C2 in it - which this page is the reason to build. The size of
the change is recorded instead: 0.51 rather than 0.45, and the two findings it
would clear.

## What a hard rule would buy

Measured by `scripts/measure_telemetry_gate.py`, over the same 18 folds, dropping
any held-out finding whose destination ASN is in `TELEMETRY_ASNS`:

| rule | TP | FP | FN | precision | recall |
| --- | ---: | ---: | ---: | ---: | ---: |
| either detector, as shipped | 18 | 2 | 1 | 0.900 | 0.947 |
| with the telemetry gate | 18 | 0 | 0 | 1.000 | 1.000 |

Two findings dropped, both false positives, neither a labelled endpoint. Every
labelled endpoint in the corpus is on a hosting provider (VDSINA, MivoCloud,
DigitalOcean, Eonix, one unrouted address), not on a hyperscaler.

## Why it is not shipped

Because the corpus cannot price the risk. A real C2 hosted on Azure, Google Cloud
or AWS - and plenty are - would be dropped by that rule, and this corpus contains
no such case, so the measured 1.000/1.000 would be the number a reader saw for a
rule that fails exactly where hosting is cheapest.

What the measurement does say is narrower and still useful: on 18 captures of real
malware traffic, every false positive the combined rule still produces comes from
one /24 of one network, and the existing discount is not strong enough to keep a
245-second Microsoft beacon under the line. If that discount is to change, it
should change with a corpus that includes a hyperscaler-hosted C2 in it, and this
page is the reason that corpus is worth building.

`results/telemetry_gate.json` holds the measurement, including the dropped
findings and the ASN of every labelled endpoint; `scripts/measure_telemetry_gate.py --check`
fails when it stops matching the committed data.

## The capture added on 24 December 2026, and what it changed

`2024-06-17-Matanbuchus-infection-with-Danbot-traffic.pcap` was added because the
corpus had no labelled endpoint on a telemetry ASN, which made the discount
unfalsifiable. It has one: `34.130.217.52`, Google Cloud, AS396982. Measured:

| run | score for the labelled endpoint | flagged at the cutoff of 55 |
| --- | ---: | :---: |
| shipped, with the telemetry discount | 36.2 (benign evidence 0.85) | no |
| no ASN table, so no discount | 68.0 | yes |

So the discount is the only reason that endpoint is missed, and the corpus now
carries a measured false negative instead of a caveat. The same capture also adds
three false positives - `194.67.193.206` on two ports and `192.229.211.108`, all
above 55 and none of them a labelled C2 - which is why the combined row reads
18 TP / 3 FP / 1 FN rather than anything better.

The gate measurement changes with it: dropping findings on telemetry ASNs can no
longer be free, because one labelled endpoint is now on one. It drops the same
three false positives and costs the one true positive, taking the held-out run to
18 TP / 0 FP / 1 FN - precision 1.000, recall 0.947 - which is the honest price of
the rule rather than the 1.000/1.000 it appeared to cost when the corpus contained
no hyperscaler-hosted C2.

## One of the three went, from a capture that is not in the corpus

Reading the HTTP Host header as a name - the fix that came out of the first real
benign capture - removed one of the three false positives this page used to
describe: an unnamed port-80 destination whose name was in the request all along.
It also halved the beacon findings on 200 MB of benign traffic, from 40 at the
shipped cutoff to 20. The other two remain, both Windows telemetry endpoints with
no name anywhere in their captures, and they are the discount-strength defect
described above.

## The benign captures, and the 25 false positives

Three captures from CSE-CIC-IDS2017 joined the corpus on 24 December 2026: Monday,
Tuesday and Wednesday working hours, each the first 200 MB of the publisher's own
pcap, fetched by HTTP range request, labelled `benign` and marked `publisher` for
the label. They are 2017 corporate traffic, and that is a real limit on what the
false-positive rate below means.

| capture | beacon findings at the cutoff of 55 |
| --- | ---: |
| Monday working hours, first 200 MB | 10 |
| Tuesday working hours, first 200 MB | 13 |
| Wednesday working hours, first 200 MB | 0 |
| the three publisher benign captures already in the corpus | 0 |

So precision falls from 0.818 to 0.265 for the beacon detector, and the combined
row from 0.900 to 0.419. That is the honest number for a working network, and it
is what this page is for: the publisher captures are malware-host traffic, so they
never showed it.

What the 25 are, from the findings themselves: ordinary HTTP and TLS connections
to ad-tech, analytics and CDN hosts - `p.adsymptotic.com`, `p.mmsho.com`,
`72.21.91.29`, `52.84.26.228` - plus unnamed port-80 destinations that repeat on a
fixed interval. None is malware.

The first fix was name reputation, and it is shipped: the committed intel table is
now the full 1M-row Tranco list instead of the top 100k, and on these captures that
change takes Monday from 20 findings to 10 and Tuesday from 18 to 13, Wednesday
staying at 0. It also removed both false positives the publisher benign captures
carried. Every number on this page and in the README was re-measured with it.

The 25 that remain are mostly destinations no list of that size names - `72.21.91.29`,
`23.208.92.71`, `64.34.226.94` - which makes the rest a detector question rather
than a list question: a beacon score that accepts timing regularity alone will keep
firing on them. The next change has to make the score require a second signal, and
this page carries the number it has to beat.
