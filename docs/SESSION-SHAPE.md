# Does the session detector need a direction term? Measured, no

The unseen-capture check turned up a session score of exactly 50.0 twice in one
capture: once on the labelled C2 and once on a benign 54 MB download, on the same
five terms. That reads like a precision failure with an obvious cause - the
scorer rewards "server pushes much more data than the client sends", which is
what a download is - and the obvious fix is to stop rewarding it.

This page is the measurement that says not to. It is here because a rejected fix
that was actually tested is worth more than a plausible one that was not.

## What the two flows looked like

Capture: `2026-12-09-SmartApeSG-ClickFix-and-post-infection-activity.pcap`.

| | labelled C2 | benign download |
| --- | --- | --- |
| Server | 92.118.234.152:443 | 51.194.112.216:443 |
| Duration | 1005 s | 123 s |
| Packets | 29,885 | 1,938 |
| Client bytes | 651,020 | 28,092 |
| Server bytes | 25,975,787 | 1,794,596 |
| Client share of bytes | 2.4% | 1.6% |
| Score | 50.0 | 50.0 |

Same five terms, same 50.0: host almost never talks to this destination (15),
session held open with N packets (15), N packets (10), server pushes much more
data than the client sends (5), client packets are small (5).

## The question that decides the fix

On the corpus the detector was written against, how much of a true positive's
bytes does the client send? If real C2 sessions send a meaningful share, a
direction term is free. If they do not, the term trades this false positive for
real recall.

`scripts/measure_session_shape.py` scores every capture in `data/manifest.json`,
takes each flagged session (score >= 50), and splits it by whether its server is
a labelled C2 for that capture.

    python3 -m beaconhunter fetch-captures --dest /tmp/bh-corpus
    python3 scripts/measure_session_shape.py --dir /tmp/bh-corpus

Result on 18 malware captures and 3 benign captures, 19 flagged sessions:

| | sessions | client share min | median | max | below 1% | below 5% | below 25% |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Labelled C2 | 15 | 0.014 | 1.35 | 36.7 | 0 | 4 | 6 |
| Not labelled | 4 | 0.007 | 0.024 | 0.059 | 1 | 3 | 4 |

**Six of the fifteen true positives send less than a quarter of the bytes the
server sends, and four send less than 5%.** Those are C2 sessions that are
downloads: the implant fetches a payload or a second stage from its own C2. A
direction term would remove them along with the false positives.

## What each candidate fix costs

Measured on the same corpus, at the detector's own flag line of 50. Precision
counts flagged sessions; recall counts labelled C2 endpoints matched, of 18.

| Variant | TP | FP | Precision | Recall |
| --- | ---: | ---: | ---: | ---: |
| As shipped | 15 | 4 | 0.789 | 0.722 |
| Direction term: drop both download terms when client share < 2% | 15 | 2 | 0.882 | 0.722 |
| Direction term, share < 5% | 13 | 1 | 0.929 | 0.611 |
| Direction term, share < 6% | 13 | 0 | 1.000 | 0.611 |
| Flag threshold 55 instead of 50 | 12 | 0 | 1.000 | 0.556 |
| Flag threshold 60 | 9 | 0 | 1.000 | 0.389 |

Every variant that removes all four false positives also drops five to six of the
eighteen labelled endpoints. There is no free version of this fix on this corpus,
and the reason is visible in the first table: a download *is* what a C2 payload
fetch looks like.

The one variant that costs nothing in recall - dropping the download terms only
below a 2% share - removes two of the four false positives and leaves two. It
buys 0.789 -> 0.882 precision for a new 2% constant and a branch that the next
unseen capture will test again. That is a tuned constant, not a fix, so it is not
shipped.

## What is shipped instead

Nothing changes in the scorer, and the low tier keeps its false positives. What
changes is the claim: `docs/EXTERNAL.md` says that a 50.0 session is evidence of
a large transfer to a rarely-contacted host and not, on its own, of a C2, and
that the four false positives in the corpus are downloads from hosting and CDN
addresses a host contacted once: Cloudflare (AS13335), DigitalOcean (AS14061),
Hetzner (AS213230) and M247 (AS9009), read out of `data/ip2asn-v4.tsv.gz` rather
than recognised by eye. The unseen benign download, 51.194.112.216, is listed in
that table as not routed, which is the table being stale for that range and not a
property of the flow.

If a future change makes this separable, the thing that will separate it is not
direction. The candidates this data suggests are the destination's ASN reputation
and the client's *round-trip* behaviour inside the session (does it send data
after the first second, or only ACKs) - neither of which the flow table records
today, and both of which are features rather than thresholds.
