# The false positives, and what removing them would cost

The leave-one-capture-out run on the combined rule flags 21 of 22 labelled C2
endpoints with 11 false positives: precision 0.656, recall 0.955. Nine of them
are on the CIC working-hours captures, and the other two sit inside one
malware capture, on an address that is not its labelled command and control.
The two misses are one capture the engine never names and one follow-up RAT's
check-in channel, both described at the end of this page. This page is
about those two, about the third one that used to be here and is gone, and about
what a hard telemetry rule would buy and cost.

**Where these numbers stand.** The counts on this page describe the state before
the beacon score stopped reading a single well-formed HTTP connection as a
check-in schedule (1 January 2027): eleven false positives, precision 0.656. That
fix took the benign captures to zero findings, so the current row is 21
true-positive flows, 0 false positives on traffic the labels assert is benign, and
2 ambiguous flows on a malware capture whose label names a different endpoint -
precision 0.913 on the strict count, 1.000 on the benign-asserted denominator
(`results/eval.json`). The history is kept because it is why the fix exists and
what the telemetry gate below was measured against; the tables in it are labelled
with the state they describe.

## The plain-HTTP shape: two of the eleven are unnamed, nine are not

The eleven false positives on the CIC working-hours captures are one shape -
plain HTTP on port 80, repeating on a short clock, every destination a CDN or
hosting edge - so the obvious rule is "a plain-HTTP beacon to an unnamed
destination is a browser refetch". Measured against the corpus, that rule is
smaller than it looks: it removes **two** of the thirteen false positives and
costs no labelled endpoint (precision 0.618 to 0.656, recall 0.955 unchanged),
because nine of the eleven carry a `Host` header naming the edge they belong to.
A named CDN edge is not an unnamed destination, and the engine already treats the
name as the evidence.

Suppressing the named ones is the destination-class question this page measures
and refuses: PeeringDB's `Content` class holds both sides of the corpus, and a
rule that removed the CDN edges would hide a C2 fronted by the same CDN. So the
two unnamed ones are discounted, the nine named ones stay on the page as false
positives, and the honest reading is that the browser-refetch shape is mostly
named traffic rather than anonymous traffic.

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
fitted on all 24 captures, so the held-out row is in-sample for this one
parameter; that is stated on the page and in the result rather than presented as
a clean held-out number. A split-half fit is the next measurement.

A stronger discount moves every telemetry finding in the
corpus, and the honest way to price it is the same corpus with a
hyperscaler-hosted C2 in it - which this page is the reason to build. The size of
the change is recorded instead: 0.51 rather than 0.45, and the two findings it
would clear.

## What a hard rule would buy

Measured by `scripts/measure_telemetry_gate.py`, over the same 24 folds, dropping
any held-out finding whose destination ASN is in `TELEMETRY_ASNS`:

| rule | TP | FP | FN | precision | recall |
| --- | ---: | ---: | ---: | ---: | ---: |
| either detector, as shipped | 21 | 11 | 1 | 0.656 | 0.955 |
| with the telemetry gate | 21 | 3 | 1 | 0.875 | 0.955 |

Five findings dropped, all five false positives, none a labelled endpoint - four CDN edges on the CIC captures and one Akamai address on Monday. Every
labelled endpoint in the corpus is on a hosting provider (VDSINA, MivoCloud,
DigitalOcean, Eonix, one unrouted address), not on a hyperscaler.

## Why it is not shipped

Because the corpus cannot price the risk. A real C2 hosted on Azure, Google Cloud
or AWS - and plenty are - would be dropped by that rule, and this corpus contains
no such case, so the measured 1.000/1.000 would be the number a reader saw for a
rule that fails exactly where hosting is cheapest.

What the measurement does say is narrower and still useful: on 24 captures of real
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

## The benign captures, and the false positives

Three captures from CSE-CIC-IDS2017 joined the corpus on 24 December 2026: Monday,
Tuesday and Wednesday working hours, each the first 200 MB of the publisher's own
pcap, fetched by HTTP range request, labelled `benign` and marked `publisher` for
the label. They are 2017 corporate traffic, and that is a real limit on what the
false-positive rate below means.

| capture | beacon findings at the cutoff of 55 |
| --- | ---: |
| Monday working hours, first 200 MB | 8 |
| Tuesday working hours, first 200 MB | 3 |
| Wednesday working hours, first 200 MB | 0 |
| the three publisher benign captures already in the corpus | 0 |

So precision falls from 0.818 to 0.409 for the beacon detector, and the combined
row from 0.900 to 0.581. That is the honest number for a working network, and it
is what this page is for: the publisher captures are malware-host traffic, so they
never showed it.

What the 11 are, from the findings themselves: unnamed addresses that repeat on a
fixed interval - `72.21.91.29`, `23.208.92.71`, `64.34.226.94`, `104.27.175.43`,
`23.194.108.45`, `124.39.4.138`, `65.39.202.99`, `52.84.26.228`, `104.28.6.120`,
`104.28.12.116`. None is malware. The browser-driven ad-tech findings that used to
lead this list are gone: a finding whose client offered `h2` in its ALPN is now
dropped by a named exclusion and counted per capture in `exclusions.browser_stack`.

The first fix was name reputation, and it is shipped: the committed intel table is
now the full 1M-row Tranco list instead of the top 100k, and on these captures that
change takes Monday from 20 findings to 8 and Tuesday from 18 to 3, Wednesday
staying at 0. It also removed both false positives the publisher benign captures
carried.

The second fix is the exclusion described above: 12 of the 25 findings at the
previous measurement came from clients that negotiated HTTP/2, a browser stack
polling ad and analytics hosts, and none of the 9 true positives in the corpus
does. Dropping those findings and counting them takes the combined row from
0.419 to 0.581 with recall unchanged in sample (0.947) and up in the held-out
folds (0.842 to 0.895), because the folds now choose a higher cutoff with less
noise to fit.

The 11 that remain are addresses no list of that size names, which makes the rest
a detector question: a score that accepts timing regularity alone will keep firing
on them. The next change has to make the score require a second signal, and
0.581 / 0.947 is the number it has to beat.

## What the 13 have in common, measured, and the second signal the data refused

Every remaining finding was measured on the signals a second-signal rule would
use: port, whether a TLS handshake or a parsable HTTP request was seen, whether the
destination was named at all, its network, how many connections it took, and bytes
per check-in.

| | true positives (10) | false positives (11) |
|---|---|---|
| port | 443 in 7, 7007, 7492, 10042 in the rest; none on 80 | 80 in 9, 443 and 59619 in the rest |
| TLS fingerprint recorded (JA3 or JA3S) | 2 of 12 | 1 of 5 |
| destination named (SNI or Host) | 1 of 12 | 1 of 5 |
| network | hosting and VPS providers: DigitalOcean, VDSINA, MivoCloud, BlatantHost, Omniline | content delivery and consumer ISPs: Akamai, CloudFront, Cloudflare, Aptum, Ucom |
| connections per destination | 1 in 7, 6, 12, 97 in the rest | 1 in 9, 10, 15 in the rest |
| bytes per check-in | 5 to 3,199,144, median 299 | 108 to 73,955, median 172 |

Read plainly: **none of the timing or volume signals separates them.** Connections
per destination overlaps (both sides have one-connection and many-connection
beacons), bytes per check-in overlaps, payload consistency overlaps, and the
absence of a name is true of 11 of 12 true positives and 4 of 5 false positives -
so "unnamed destination" cannot be the rule. A rule on any of those would have
dropped true positives to remove false positives, and the held-out split says the
same thing.

The one signal that does separate them is who owns the address: the true positives
sit on hosting and VPS networks, the false positives on content delivery and
consumer ISPs. That is reputation, so it was built from public sources and measured
rather than argued (`scripts/destination_class_audit.py`, committed output in
`results/destination_class_audit.json`):

| public source | true positives it covers | false positives it covers |
|---|---:|---:|
| CDN ranges Cloudflare and Fastly publish for themselves (`data/cdn-ranges.json`) | 0 of 12 | 1 of 5 |
| PeeringDB network type, class `Content` (`data/peeringdb-info-types.json`) | 5 of 12 | 1 of 5 |
| PeeringDB, every other class | 7 of 12 | 4 of 5 |

Neither is applied to the score. The CDN ranges remove one finding and would hide
any C2 a customer fronts with that same CDN - a common case and a bad trade for one
false positive. PeeringDB cannot be used at all: it calls a VPS host and a CDN edge
the same thing, so its `Content` class holds four true positives for four false
positives. Akamai publishes no machine-readable range list, so its addresses could
not be classified from its own source either.

That was the honest end of this line of work at the time: on that corpus, no public
classification separated a benign destination from a C2 destination without suppressing
detections. The detector's blind spot was the CDN-fronted C2, and it is written into
docs/METHOD.md rather than hidden behind a rule.

**How it resolved, and then partly unresolved.** The refusal above was right about the address
and wrong about the only thing left to weigh. The precision fix of 1 January removed the nine
false positives this section was arguing about, and with them the split it was measuring: on a
25-capture corpus the PeeringDB Content class then held true positives and no false positive at
all. The wider corpus does not support that reading, and this page records the correction rather
than the older claim. On 27 captures, with five CIC-IDS2017 benign prefixes instead of three, the
Content class holds 5 of the 12 true positives and 1 of the 5 false positives, and one false
positive sits inside a published Fastly range. Both are on the Thursday prefix: `23.15.4.8:80`
(Akamai, Content class, 17 check-ins at 159 bytes) and `151.101.1.181:80` (Fastly's anycast
address, 32 check-ins at 1.4 KB). A browser or an updater polling a CDN-fronted site on a fixed
clock looks like a beacon on plain HTTP, where the browser-stack exclusion cannot fire because
there is no ALPN to read.

So the class separates, but not cleanly: 5 true to 1 false, where this page used to say 5 to 0.
The CDN-range list would remove exactly that one false positive, and it stays unapplied. The
price of refusing it is now measured rather than argued: precision 0.706 as shipped, against
0.750 if the list suppressed that finding - 12 true and 4 false instead of 12 and 5 - for a rule
that would hide any C2 a customer fronts with Cloudflare or Fastly. One false positive is a
better trade than a blind spot, and this is what the trade costs.

The decision the refusal recorded still stands for what it was protecting: nothing here
suppresses a finding by destination class, and the CDN-fronted C2 is still a blind spot that
no rule in this tool closes.

## The exchange, not the address (2027-01-01)

The paragraph above is still right about the address: no public classification separates a benign
CDN edge from a C2 one. What it left out is that the address was never the whole difference. Every
false positive this tool made on real benign traffic - nine of them, on the 0.751 GB of benign
captures in the corpus - was the same shape: **one TCP connection on port 80 that carried a
well-formed HTTP request**, to an ordinary site served from a CDN edge. The Host header named the
site (`www.iloveoldschoolmusic.com`, `r.disneybaby.com`), the connection refreshed on a ten-second
cadence, and the beacon score read that cadence as a check-in schedule. Not one of the thirty
labelled findings in the corpus carries an HTTP request at all.

So the rule is the exchange and not the address: a single TCP connection carrying a well-formed
HTTP request is a web fetch, and the cadence inside it belongs to the page. It discounts the beacon
score only, which keeps the session and reconnect detectors scoring the same connection - that is
how the labelled HTTP command and control in the corpus (5.252.177.69:80) stays found - and the
destination being a CDN edge still decides nothing on its own.

Measured over the whole corpus in the same run, before and after:

| | true positives | false positives | false negatives | precision | recall |
| --- | --- | --- | --- | --- | --- |
| before | 21 | 11 | 1 | 0.656 | 0.955 |
| after | 21 | 2 | 1 | 0.913 | 0.955 |

and on the benign captures alone, findings at the published thresholds went from 9 to 0 - 12.0 per
GB to 0.0 per GB. The two false positives that remain are both on malware captures, one of them the
Class B finding on 194.67.193.206, which stays flagged on purpose.

The blind spot this does not fix: an HTTP command and control that makes one long-lived connection
and checks in inside it, with no second connection and no session shape, would now be discounted by
the beacon score. The session detector still sees the connection, so it is not invisible, but the
beacon score alone would miss it. That is written here rather than discovered later.
