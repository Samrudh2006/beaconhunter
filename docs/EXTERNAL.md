# External checks

Captures that are **not** part of the 24-capture corpus, measured on their own.
These figures are never folded into the corpus numbers and never appear in the
README results table: each one names its dataset, its date and the command that
reproduces it, because a number without those three is not a measurement.

The corpus itself is a fixed set of 24 public captures with published IOCs. An
external check exists to find out where the method stops working, and to keep
that answer honest when a capture arrives that the corpus does not represent.

Every figure below is produced by `scripts/external_check.py`, which reads
`data/external.json` (publisher URL, zip password, published labels), downloads
each capture from its publisher, analyses it with the committed intel and prints
which labels a finding matched and what the closest miss scored:

```bash
python scripts/external_check.py --dir /tmp/beaconhunter-external
```

## The current measurement, all five captures

Measured 2026-12-29 by `python scripts/external_check.py --dir /tmp/external --out results/external.json`.
`results/external.json` is the record: one row per capture, one entry per published
label with the score of its closest candidate. **3 of 15 published names found**
across 5 captures.

| capture | measured | names found | precision |
|---|---|---|---|
| `clearfake-windows-2026-11-13` | 2026-12-29 | 1 of 5 | 0.500 |
| `clearfake-macos-2026-11-12` | 2026-12-29 | 0 of 1 | no finding above the cutoff |
| `amos-macos-2026-10-02` | 2026-12-29 | 1 of 6 | 1.000 |
| `smartapesg-2026-12-09` | 2026-12-29 | 2 of 2 | 1.000 |
| `smartapesg-2026-12-02` | 2026-12-29 | 0 of 1 | 0.000 |

Two things changed since this page's first version, which is why the numbers above
are not the "3 of 12" it used to state. The manifest grew from three captures to
five, and the 2026-12-09 SmartApeSG capture - measured 1 of 2 when it was written up
below - now scores 2 of 2: `45.84.222.15` reaches 58.0 on the beacon detector where
it used to score 11.7, after the session and timing work that followed. A published
figure that improves is as worth restating as one that gets worse.

The per-capture sections below are the write-ups from when each capture was
measured; where a result has moved since, the table above and
`results/external.json` stand.

## 2026-12-09 SmartApeSG ClickFix, post-infection activity (Windows)

Measured 2026-12-24. This is the newest capture in the set and the first one
measured after the shared-CDN fix, on a campaign family the corpus does not
carry.

| | |
|---|---|
| Publisher | Malware Traffic Analysis, post 2026-12-09 |
| Capture | `2026-12-09-SmartApeSG-ClickFix-and-post-infection-activity.pcap` (85.3 MB zip, password `infected_20261209`) |
| Size | 95,711 packets parsed, 73 flows, one host `10.12.9.101` |
| Labels | the two post-infection endpoints in the publisher's notes: `92.118.234.152:443` (`chaseandtufa.beer`) and `45.84.222.15:443` (`shared1hub.net`) |

**Result at the published cutoffs (beacon 55, session 50): 1 of 2 labels found,
precision 0.500.**

| label | outcome |
| --- | --- |
| `92.118.234.152:443` | found, score **50.0** (session) - exactly on the line |
| `45.84.222.15:443` | missed; best score 11.7 (beacon) |

**Why the hit is not worth much.** The found endpoint scored 50.0 on four
reasons: never-talked-to destination, session held open 17 minutes with 29,885
packets, server pushing more than the client, and small client packets. The one
unmatched finding in the same capture scored 50.0 on the *same four reasons* -
it is a 54 MB download from a legitimate address. So the detector found the C2
on evidence it also fires on for a download, which is a precision failure the
aggregate 1.000 on the corpus does not show. This capture is one case, and one
case is not a trend, but it is the kind of case the corpus does not contain.

**The miss is a check-in the timing detector does not see.** `45.84.222.15` got
six POSTs over TLS 1.3 in the publisher's write-up. Six events is not a
schedule, and the beacon detector scored it 11.7. The session detector did not
score it at all, because the flow is short. A family that sends a handful of
posts and stops is invisible to both detectors, and this file says so rather
than leaving the aggregate recall of 1.000 to imply otherwise.

## 2026-12-02 SmartApeSG ClickFix, C2 traffic (Windows)

Measured 2026-12-24.

| | |
|---|---|
| Publisher | Malware Traffic Analysis, post 2026-12-02 |
| Capture | `2026-12-03-C2-traffic-from-initial-infection-when-follow-up-malware-is-sent.pcap` (the publisher's zip carries two captures; the C2 traffic is in this one) |
| Size | 4,724 packets, 1 flow, one host `10.12.2.53` |
| Labels | `sunflowersacristy.org:443`, the "bot management" server named in the publisher's notes |

**Result: the label cannot be matched from this capture, and the one finding is
unlabelled.** The destination the tool reports is `89.124.103.180:443`, scored
63.3 (beacon, above the 55 line) and 50.0 (session). The name
`sunflowersacristy.org` does not appear anywhere in the capture in plaintext,
and the domain resolves to a different address today (`91.84.101.21`), so
nothing ties the finding to the label - and nothing rules it out either.

This is recorded as **unverified**, not as a hit and not as a miss. A name label
on a domain that moves needs the SNI from the capture to be usable, and this
capture does not carry it. `scripts/external_check.py` prints it as missed,
which is the honest mechanical answer to "did a finding carry this name".

## 2026-11-13 ClearFake ClickFix pushes ACR/Amatera Stealer (Windows)

Measured 2026-12-23.

| | |
|---|---|
| Publisher | Malware Traffic Analysis, post 2026-11-13 |
| Capture | `2026-11-13-CleaFake-pushes-ACR-Amatera-Stealer-on-Windows.pcap` (41.8 MB, zip password scheme from the site's about page) |
| Size | 51,294 packets, 95 flows, 7 minutes, one host `10.11.13.128` |
| Labels | the five post-infection C2 domains in the publisher's notes: `socket.hollowick.cc`, `edge.wickenfell.cc`, `we.datanode.in.net`, `reg.datanode.in.net`, `brunchusher.global` |

**Why this capture is hard.** All five names are served from Cloudflare
addresses (`104.21.61.183`, `104.21.95.30`, `104.21.95.123`, `172.67.164.75`,
`172.67.144.195`), and a Cloudflare address also carries thousands of unrelated
sites. An IP label cannot express the question: a finding on a Cloudflare
address would "match" a label it has nothing to do with, and the C2 itself
matches nothing. So this capture is scored by **name** (the SNI of the flow),
which is the only part of the destination that identifies the peer.

**Result at the published cutoffs (beacon 55, session 50), matched by name:**

| | C2 names found | best score | precision on this capture |
|---|---:|---:|---:|
| before the shared-CDN fix | 0 of 5 | 38.6 | – |
| after the shared-CDN fix | 1 of 5 | 62.6 | 1.000 (the only finding at 55) |

The one that is found is `edge.wickenfell.cc`: 27 client events over 131 s at a
4.5 s median gap, 8.5% jitter, so it is a poll and the timing detector sees it.

**The four that stay missed.** They are payload downloads, not check-ins:
1.0-4.0 MB down against 12-84 KB up, in flows of 2-119 s, with no repeating
shape. The session detector scores them 20-35 and the beacon detector 0,
because there is nothing periodic and nothing session-shaped in them. This file
does not claim otherwise, and the fix below does not change it.

**The fix.** The telemetry-ASN discount was keyed on the address, and the
address is shared, so the discount fired on exactly the traffic that is not
telemetry: `edge.wickenfell.cc` scored 69.6 before the discount and 38.6 after
it, because its Cloudflare address is in `asn.TELEMETRY_ASNS`. The discount now
applies only when the client named the destination and that name is in the
popularity list, or when there is no name to judge
(`analyze.telemetry_discount_applies`). A named destination nobody uses keeps
its score.

On the 18-capture corpus the change was free: 18 TP / 1 FP / 0 FN, precision
0.947, recall 1.000 before and after at the time of that measurement. The
committed row has since moved to 18 TP / 0 FP in sample and 18 TP / 2 FP held
out, because of the reconnect fix at the end of this section.

## 2026-11-12 ClearFake ClickFix pushes Essential macOS Stealer

Measured 2026-12-23, same campaign as the capture above.

| | |
|---|---|
| Publisher | Malware Traffic Analysis, post 2026-11-12 (second post of the day) |
| Capture | `2026-11-12-Clearfake-ClickFix-for-Essential-macOS-stealer.pcap` (18.7 MB) |
| Size | 17,831 packets, 155 flows, 27 minutes, one host `10.11.11.51` |
| Labels | the publisher's C2 for the stealer, `zhxnmxcm.lol`, plus the two ClickFix delivery hosts in the notes (`8hk76a2q.evine.store`, `pnuu7oc3.evine.store`) |

**Result.** 1 of 1 C2 name found: `zhxnmxcm.lol`, score 62.1, 19 connections
to `172.67.144.114:443` in the capture. It is the only finding at 55, so
precision on this capture is 1.000. The delivery host that appears
(`8hk76a2q.evine.store`, 46 packets, 25 KB down) is a one-shot fetch and is not
flagged, which is the same shape as the four misses in the Windows capture.

**This capture found a defect in attribution, now fixed.** The C2 is a
*reconnect* beacon: 19 separate connections to the same address, scored from
their start times. Reconnect rows were built from a representative flow but
carried `sni: None`, so the finding was flagged and could not be attributed to
a name at all - the one thing a shared CDN address needs. Reconnect rows now
carry the name, JA3 and ALPN of the first flow in the group that has a
ClientHello. The score does not change (62.1 before and after); what changes is
that the finding says `zhxnmxcm.lol` instead of nothing, so it can be matched
against a name label. On the 18-capture corpus the change moves no number:
18 TP / 1 FP / 0 FN at the time, same thresholds in all 18 folds.

## What the shared-CDN change touches in the corpus

Withholding the discount is a change in the other direction, so it needs a
blast radius rather than an assurance. `scripts/shared_cdn_audit.py`
counts every flow in the 18 captures whose destination is on a telemetry ASN
and carries a name, and splits them by whether that name is in the popularity
list:

| | flows |
|---|---:|
| named flows on a telemetry ASN | 329 |
| discount kept (the name is the platform's own) | 312 |
| discount withheld (the name is not in the list) | 17 |
| of the withheld, in the infected captures | 16 |
| of the withheld, in a benign capture | 1 |
| of the withheld, reported as a finding at any score | 0 |

The single benign one is `beeflex.online` in the initial-download capture: 975
packets in 0.8 s, a download, not a schedule. None of the 17 is reported as a
finding at all, at any score, in any of the 18 captures: they are one-shot
flows, and the discount was the only thing the detector would have had to say
about them. That is why the false positive that remains is the same finding
before and after the change, and the script prints the score of each one so the
claim can be checked rather than trusted.

**What is not measured.** A legitimate service that polls its own
Cloudflare-hosted name on a schedule. The corpus has no such traffic, so that
risk is stated rather than measured: such a client now keeps its score instead
of being discounted, and could cross the beacon cutoff if its timing is regular.
The reason field says the discount was withheld and why, so the analyst sees it
rather than being handed a silent score.

## 2026-10-02 Atomic macOS (AMOS) Stealer from an ad impersonating Claude Code

Measured 2026-12-23. A different family, kept for the same reason: it is a
macOS stealer whose C2 is mostly plain HTTP to bare addresses, which exercises
the other half of the detector.

| | |
|---|---|
| Publisher | Malware Traffic Analysis, post 2026-10-02 |
| Capture | `2026-10-02-AMOS-Stealer-traffic.pcap` (24.5 MB) |
| Size | 27,893 packets, 759 flows, 20 minutes, one host `10.10.2.178` |
| Labels | the post's own post-infection table: `152.42.143.45:80`, `199.91.221.4:80`, `193.233.210.226:80`, plus the staging and payload domains `lake-90.com`, `loop-88.com`, `delta-canvas.com` |

**Result.** 1 of 6 labels found, precision 1.000 (it is the only finding at the
cutoffs): `199.91.221.4:80`, beacon 71.3 - 79 client events over 15 minutes at a
25 s median gap with 0% jitter, a `/ws/sync` poll. The other five are missed:

- `152.42.143.45:80` is nine short `POST /api/metrics/run` and `POST /contact`
  check-ins of 10-16 packets each, plus one 4,373-packet upload of 3.9 MB. The
  upload is the closest miss in the file at **45.0** - both IP-literal facts
  fire on it (+15 for the Host being an address, +20 for a client-dominant
  session of 20+ packets), and it still lands five points under the line
  because port 80 is ordinary, the host contacted that address nine times so
  rarity gives nothing, and there is no session-length evidence in a 7-second
  flow.
- `193.233.210.226:80` is two requests in half a second, `delta-canvas.com` is
  two 500 KB payload downloads, and `lake-90.com` / `loop-88.com` are one-shot
  fetches of the ClickFix script.

**What this capture adds to the picture.** It is the first external capture
where the new HTTP and IP-literal facts do the work rather than the ASN fix, and
it shows their ceiling: they take a bare-IP upload from 10 to 45, which is a
real move and not a detection. Reaching 50 there would mean lowering the
session cutoff, which costs false positives on the corpus, so the number stays
45 and the miss stays a miss.

## What the session detector's 50.0 means

The 2026-12-09 capture produced a session score of exactly 50.0 twice: on the
labelled C2 and on a benign 54 MB download, on the same five terms. That is a
precision result worth stating plainly. **A 50.0 session is evidence of a large
transfer to a rarely-contacted host, not of a C2 on its own.** Both flows sent
about 2% of their bytes from the client, which is what a download looks like.

The obvious fix - stop rewarding "server pushes much more data than the client
sends" - was measured against the corpus this detector was written against and
rejected: six of its fifteen true-positive sessions are downloads too, so the
term removes five or six of eighteen labelled endpoints along with the false
positives. What shipped instead is a bug fix and one shape term: the parser was
reading Ethernet padding as a 6-byte client payload on every ACK, and the session
scorer now adds 10 points when the client keeps sending after the first second.
With both, the benign download scores 45.0 and stays clear while the labelled C2
scores 55.0 and is flagged, and the corpus precision goes to 1.000 at unchanged
recall. `docs/SESSION-SHAPE.md` has the table and what each candidate cost.

## The family so far

Three captures, twelve published labels (names where the publisher named a
host, addresses where it did not), all measured 2026-12-23:

| capture | labels | found at the published cutoffs | what the found ones have |
|---|---:|---:|---|
| 2026-11-13 ClearFake Windows (ACR/Amatera) | 5 | 1 | a poll: 27 events over 131 s at a 4.5 s median gap |
| 2026-11-12 ClearFake macOS (Essential) | 1 | 1 | reconnects: 19 connections to one address |
| 2026-10-02 AMOS macOS | 6 | 1 | a poll: 79 events over 15 min at 25 s, 0% jitter |
| **total** | **12** | **3** | |

The split is structural, not a threshold problem: all three that are found
repeat in time, and the nine that are missed are one-shot fetches, short
POST check-ins and payload uploads or downloads with no timing shape. The
closest miss is 45.0, five points under the line. A detector built on timing
and session structure cannot reach these, and lowering a cutoff would not
change that - it would only add false positives. Catching them needs a
reputation or payload signal this tool does not have, and the honest statement
is that these three captures are a quarter covered.

**Reproduce.**

```bash
curl -LO https://www.malware-traffic-analysis.net/2026/11/13/2026-11-13-CleaFake-pushes-ACR-Amatera-Stealer-on-Windows.pcap.zip
unzip -P infected_20261113 2026-11-13-CleaFake-pushes-ACR-Amatera-Stealer-on-Windows.pcap.zip
python -m beaconhunter analyze 2026-11-13-CleaFake-pushes-ACR-Amatera-Stealer-on-Windows.pcap --min-score 40
```

The finding to look for is `104.21.95.30:443` with `edge.wickenfell.cc` in the
context column.

**What this does not show.** One capture, one family, labels from the
publisher. It is not a benchmark and it does not move the corpus number. What
it does show is the shape of the remaining gap: a family that fetches its
payloads over clean TLS from one-shot names on shared CDN addresses is invisible
to a timing and session detector, and catching it needs a reputation or payload
signal that this tool does not have.

## 2026-12-24: the reconnect path was scoring without benign evidence

The attribution fix above gave a reconnect finding its name but not its
consequence. The single-flow path computed benign evidence from the SNI and the
destination ASN and passed it to the scorer; the reconnect path passed nothing, so
a periodic check-in to a named telemetry endpoint was scored as if the address
were unidentified. On this corpus that produced one held-out false positive:
`52.123.128.14:443`, SNI `ecs.office.com`, score 62.4 against a cutoff of 50.

Both paths now call one function, `analyze.benign_evidence_for`, and the guard
behind it asks whether the name belongs to the platform that owns the address
(`asn.TELEMETRY_DOMAINS`) rather than whether the name is popular. Measured over
the 18 captures:

| row | before | after |
| --- | --- | --- |
| combined, in sample | 18 TP / 1 FP, precision 0.947 | 18 TP / 0 FP, precision 1.000 |
| combined, held out | 18 TP / 3 FP, precision 0.857 | 18 TP / 0 FP, precision 1.000 |
| beacons alone, held out | 8 TP / 3 FP, precision 0.727 | 8 TP / 2 FP, precision 0.800 |

Seventeen beacon rows changed, all reconnect rows, and no labelled endpoint lost
its finding. A nameless destination on a telemetry ASN keeps the discount because
refusing it was measured first: it turns three Windows telemetry endpoints into
70-to-83-point false positives. The remaining two false positives are a discount
*strength* defect, recorded in `docs/FALSE-POSITIVES.md`, not a guard defect.

### The discount strength, raised on the same day

The two remaining false positives were both discounted at 0.85 and still crossed,
and `scripts/measure_telemetry_gate.py` said what would clear them: a
`BENIGN_DISCOUNT` of 0.508 and 0.471 against the shipped 0.45. Measured at 0.51,
0.55 and 0.60 over the same 18 captures:

| BENIGN_DISCOUNT | in sample, 55 | held out, combined | beacons alone, held out |
| --- | --- | --- | --- |
| 0.45 (was shipped) | 9 TP / 0 FP | 18 TP / 2 FP, 0.900 | 8 TP / 2 FP, 0.800 |
| 0.51 | 9 TP / 0 FP | 18 TP / 1 FP, 0.947 | 8 TP / 1 FP, 0.889 |
| **0.55 (ships)** | 9 TP / 0 FP | **18 TP / 0 FP, 1.000** | **8 TP / 0 FP, 1.000** |
| 0.60 | 9 TP / 0 FP | 18 TP / 0 FP, 1.000 | 8 TP / 0 FP, 1.000 |

0.51 clears one of the two because the fold cutoffs move with the scores: with the
finding at 47.2 the fold prefers 45, where it still crosses. 0.55 clears both, and
0.60 buys nothing that 0.55 does not, so 0.55 ships as the smallest value that
clears the measured defect. This parameter was chosen on all 18 captures, which
means the held-out rows in the table above are in-sample for it; they are
reported with that caveat rather than as a clean held-out result, and a
split-half fit is the next measurement. No true positive is lost at any of the three values
and no other published row moves. The cost is named: a hyperscaler-hosted C2 that
names itself inside the platform's own domains would be discounted at 0.55, and
this corpus has no such case.

### The split says the corpus cannot choose

`scripts/measure_discount_split.py` fixes the discount on one half of the captures
and scores the other half untouched, then swaps the halves. Halves are the
manifest order, so a side holds 7 malware captures, 1 or 2 benign ones and 10 or 9
labelled endpoints. At the published cutoffs of beacon 55 and session 50, all four
candidates (0.45, 0.51, 0.55, 0.60) score identically on both fitting halves and
on both test halves: 13 TP / 0 FP on one side, 12 TP / 0 FP on the other.

So the split does not select 0.55, and it does not contradict it either: at the
shipped cutoffs the discount changes nothing measurable on this corpus. The two
false positives that motivated the change exist only inside the
leave-one-capture-out folds, where the cutoff falls to 45 or 50. That makes 0.55 a
value justified against the fold-level cutoffs, not against the configuration the
tool ships, and 18 captures cannot separate it from 0.45. The honest options are
recorded in `results/discount_split.json`: keep 0.55 with that label, or revert to
0.45 and name the two findings again.
