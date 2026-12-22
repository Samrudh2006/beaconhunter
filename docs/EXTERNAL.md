# External checks

Captures that are **not** part of the 18-capture corpus, measured on their own.
These figures are never folded into the corpus numbers and never appear in the
README results table: each one names its dataset, its date and the command that
reproduces it, because a number without those three is not a measurement.

The corpus itself is a fixed set of 18 public captures with published IOCs. An
external check exists to find out where the method stops working, and to keep
that answer honest when a capture arrives that the corpus does not represent.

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

On the 18-capture corpus the change is free: 18 TP / 3 FP / 0 FN, precision
0.857, recall 1.000 before and after, and the three false positives are the
same three findings.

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
18 TP / 3 FP / 0 FN, same thresholds in all 18 folds.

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
about them. That is why the three false positives are the same three findings
before and after the change, and the script prints the score of each one so the
claim can be checked rather than trusted.

**What is not measured.** A legitimate service that polls its own
Cloudflare-hosted name on a schedule. The corpus has no such traffic, so that
risk is stated rather than measured: such a client now keeps its score instead
of being discounted, and could cross the beacon cutoff if its timing is regular.
The reason field says the discount was withheld and why, so the analyst sees it
rather than being handed a silent score.

## The family so far

Two ClearFake captures, six published C2 names, both captures measured
2026-12-23:

| capture | C2 names | found by name at the published cutoffs | what the found ones have |
|---|---:|---:|---|
| 2026-11-13 Windows (ACR/Amatera) | 5 | 1 | a poll: 27 events over 131 s at a 4.5 s median gap |
| 2026-11-12 macOS (Essential) | 1 | 1 | reconnects: 19 connections to one address |
| **total** | **6** | **2** | |

The split is structural, not a threshold problem: the two that are found repeat
in time, and the four that are missed are one-shot payload downloads over clean
TLS (1.0-4.0 MB down against 12-84 KB up) with no timing or session shape. A
detector built on timing and session structure cannot see them, and lowering a
cutoff would not change that - it would only add false positives. Catching them
needs a reputation or payload signal this tool does not have, and the honest
statement is that this family is half-covered.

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
