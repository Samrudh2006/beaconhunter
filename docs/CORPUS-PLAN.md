# Growing the labelled corpus

The measurement that produced this page's current numbers also showed its limit:
choosing the telemetry discount on one half of the captures and scoring the other
half gives every candidate the same score on both halves
(`results/discount_split.json`). Eighteen captures cannot separate 0.45 from 0.55,
and they cannot separate 45 from 55 either. The corpus is the bottleneck, not the
tuning, so the next work is captures rather than more sweeps.

## The target, and why each part of it

| what | now | target | why that number |
| --- | ---: | ---: | --- |
| labelled C2 endpoints found | 18 | **40 or more** | one false positive costs `1/(TP+1)` of precision: at 18 it is 5.3 points, at 40 it is 2.4 |
| malware captures | 14 | **30 or more** | a capture is the unit the folds separate, so the fold count is what a held-out claim rests on |
| benign captures | 3 | **20 or more** | one false positive on three benign captures is a 33% capture-level rate; on twenty it is 5% |
| labelled endpoints on a telemetry ASN | 0 | **at least 1** | the telemetry discount's risk is currently a caveat, because no labelled endpoint is on Azure, AWS, GCP, Cloudflare, Akamai or Fastly |

A single false positive should move precision by less than a few points, and the
benign side should be large enough that one capture cannot dominate it.

## Where the captures come from

1. **Malware Traffic Analysis** (`malware-traffic-analysis.net/2026/`, and the year
   indexes back to 2013). Every capture in the corpus today came from here, and
   each post prints its own IOC list, so the labels are the publisher's. The 2026
   index alone lists two to six posts a month; two years of archive at two posts a
   month is 48 candidate captures. This is the main source.
2. **Stratosphere IPS / CTU-13** (`stratosphereips.org/datasets-overview`), whose
   botnet captures carry IP-level labels for the botnet addresses, plus the
   Malware Capture Facility's labelled captures. A different lab with a different
   labelling convention, so it enters the manifest with its own `label_source`
   rather than being merged into one figure.

Fetching is a courtesy, not a scrape: a few requests a second at most, `robots.txt`
honoured, and every download cached by manifest hash so a re-run does not ask the
site again. It is one person's site and the corpus depends on it staying up.

## Label provenance, per capture

Every manifest entry carries `label_source`, and it is one of exactly two values:

- `publisher` - the address is printed in the capture's own write-up.
- `derived` - this repository worked the address out (from DNS, from a
  certificate, from the traffic).

The two are never merged into one accuracy figure. A derived label scored against
the detector that derived it is a number fitted on itself, which is the same leak
the discount split was written to expose. Reports that include derived labels say
so and give the two figures separately.

## What a bigger corpus will not do

It will not settle 45 versus 55. Those cutoffs differ by a handful of findings, and
even at 40 endpoints a handful is a few points of precision. What a bigger corpus
does is make a single false positive cheap enough that the cutoff choice stops
being what the page is really about - which is the point of growing it.

## Status

Specified 2026-12-24. Not started: the fetch pipeline, the manifest fields and the
nightly regression's new runtime come with the first batch of captures, and the
nightly job is allowed to get slower than its current ~15 seconds to pay for them.
