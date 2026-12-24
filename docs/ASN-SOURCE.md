# The ASN source: what it is and what has to be measured before it ships

The session score asks a question the packet alone cannot answer: is the far
end of this flow the kind of network a beacon would talk to? That needs a
category per ASN - hosting, ISP, business - not just an AS number. Until now
this project had no source for it, so ASN reputation was written off as a paid
feed. That was wrong.

## The source

[OpenASN](https://github.com/openasn/openasn) publishes an offline, nightly
build of per-ASN metadata. The core data is **CC0**: the project's stated rule
is that only data whose exact redistributed form carries explicit rights goes
in, that aggregators never go in, and that ShareAlike never goes in, so the
core carries no attribution obligation that would leak into this repository.

Checked on 24 Dec 2026 against the release tagged `latest`:

| | |
| --- | --- |
| Build id | `2026-12-23T10:00:01Z` |
| File | `asn-categories.csv` (3,090,285 bytes, sha256 `f75c555c…e02859`) |
| Records | 120,576 ASNs |
| Columns | `asn, org, country, category, network_role, openasn_flags` |
| Categories present | business 63,005 · isp 27,405 · hosting 12,421 · education_research 7,087 · government_admin 6,078 · blank 4,580 |
| Also published | `openasn-ipv4.bin` (405,201 records, 5.9 MB), `openasn-ipv6.bin`, `openasn-orgs.bin`, `ATTRIBUTION.md`, `fetch-manifest.json` |

The IP-to-ASN backbone is in the same release, so the mapping from a flow's
address to a category is a local lookup with no API call and no per-lookup cost,
which is the only form that fits a tool that has to run offline.

## What it would change, and what it must not

The session features already measure how much data a client sends after the
first second, and that was enough to reject the obvious wrong fix (see
`SESSION-SHAPE.md`). ASN category is a different signal: a 54 MB download from
a hosting ASN and a 54 MB download from a consumer ISP are the same shape and
different situations, and only the category tells them apart.

It also cuts both ways, which is why it cannot ship on the strength of being
available:

* an ASN category is not reputation. A hosting ASN is where most of the
  internet's servers live, including the benign ones; scoring "hosting" as
  suspicious by itself would flag every CDN download in the corpus.
* the categories are third-party assertions with no date on the row, so a
  category can be stale in either direction.

## The test it has to pass first

Same standard as every other term in this project: measured on both corpora,
four ways, before any weight changes.

1. Benign 54 MB download: must stop scoring, or not start.
2. Labelled C2 flows: must keep scoring.
3. Recall on the 18-capture corpus: must not fall below the committed 0.947.
4. The category has to do the work, not the AS number: report the per-ASN
   breakdown for the flows it moves, so a result that is really "one ASN in the
   corpus" cannot be mistaken for a general rule.

If it fails 3 or 4, it is recorded here as a rejected term with its numbers,
the way `SESSION-SHAPE.md` records the rejected download-shape fix.
