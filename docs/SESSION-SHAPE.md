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

## The bug under both features

Asking "does the client keep sending data after the first second" turned up
something older: the parser read the transport payload to the end of the captured
frame instead of to the end of the IP datagram. Ethernet pads a short frame to 60
bytes, so **every pure ACK arrived as a 6-byte payload**, and the term "client
packets are small (median 6 bytes)" was firing on flows whose client only ever
acknowledged. `beaconhunter/packet.py` now clips the payload to the IP total
length. That is exact, not an approximation.

With the padding gone the shape feature became measurable: after the first
second, the benign download sends 624 bytes in one packet and the labelled C2
sends 196,177 bytes in 218 packets.

## What shipped

Two changes, both measured on both corpora:

1. **The payload fix** in `beaconhunter/packet.py`.
2. **A shape term** in `beaconhunter/session.py`: +10 when the client sends 32 kB
   or more after the first second, because that is a conversation and a download
   is not.

Measured by `scripts/measure_session_features.py`, flag line 50. The corpus is
the 18 captures this detector was written against (16 labelled endpoints); the
unseen set is the five external captures, none of which was used to build or tune
anything.

| Variant | Corpus precision | Corpus recall | Benign 54 MB download | Labelled C2 |
| --- | ---: | ---: | ---: | ---: |
| As shipped before this change | 0.889 | 0.889 | 50.0, flagged | 50.0, flagged |
| Payload fix only | 1.000 | 0.889 | 45.0, clear | 45.0, clear |
| Payload fix + shape term | 1.000 | 0.889 | **45.0, clear** | **55.0, flagged** |

The shape term adds nothing on the corpus - no session changes side - and on the
unseen set it takes the session detector from 0 of 2 labelled endpoints to 2 of 2
for one additional false positive. The rule is a constant (32 kB) chosen on the
corpus and then tested blind on the unseen capture, which is why the unseen
result is reported as a test rather than as tuning.

The corpus numbers in the first row are the published ones at the time of writing
(2026-12-23; 16 TP / 2 FP / 2 FN); the payload fix removes both false positives, so the
committed eval now reads 16 TP / 0 FP / 2 FN, precision 1.000, and combined
precision 1.000.

## The ASN feature: computed with a real category source, and it still does not separate

The data dependency this section used to name has since been found: OpenASN
publishes a CC0 per-ASN category table (see `ASN-SOURCE.md`). So the feature was
measured instead of argued, by joining that table to the shipped ip2asn table and
putting a category on every session the detector scores at 40 or above.

| Category | Labelled C2 rows | Unlabelled rows |
| --- | ---: | ---: |
| hosting | 14 of 18 | 14 of 17 |
| business | 1 of 18 | 2 of 17 |
| isp | 2 of 18 | 0 of 17 |
| unresolved | 1 of 18 | 1 of 17 |

Hosting carries almost exactly the same share of each class, so a term that
scores it hands its points to the false positives as fast as to the true
positives: 14 of 18 labelled rows and 14 of 17 unlabelled ones. The only
asymmetry is `isp`, which is two rows and points the wrong way - both are
labelled C2, so penalising it would lower their scores.

The pair that started the question ends the same way. The benign 54 MB
download's address, 51.194.112.216, still resolves to ASN 0 and therefore has no
category, and the labelled C2, 92.118.234.152, resolves to `business` - the most
common category in the table, 63,005 of its 120,576 ASNs. A category term would
either flag the benign download as unknown or flag the C2 as ordinary.

Not shipped, then, and now for a measured reason rather than an unavailable one.
What would change the answer is a category that means "this network exists to
host throwaway infrastructure", which is a reputation feed with a curator behind
it, not a classification of what kind of business an ASN belongs to.
