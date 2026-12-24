# Lighthouse scores

Measured on the live landing page with Lighthouse 12 (mobile emulation, Moto G, 4x CPU throttle, simulated slow 4G), headless Chrome, cold load. One run per page; the numbers are a single sample, not an average.

Page: https://samrudh2006.github.io/beaconhunter/ - the root URL, which is the landing page. The console at /beaconhunter/demo/ is measured separately if it is measured at all.

| run | performance | accessibility | best practices | SEO | CLS |
|---|---|---|---|---|---|
| before the landing page was restored | not measured | not measured | not measured | not measured | not measured |
| current | 100 | 100 | 100 | 100 | 0 |

Largest Contentful Paint 1.00s, Total Blocking Time 0ms, Cumulative Layout Shift 0.000.

The row before this one is not a number: until this commit the root URL served a 3,958-byte redirect stub to ./demo/, so there was no landing page to measure. The first honest measurement is the current row.

## What these numbers do not claim

- A single cold run. Re-running moves each score by a point or two; treat a one-point difference as noise, not a change.
- Mobile emulation only. Desktop scores are higher and are not shown here.
- Lighthouse measures the page, not the tool. A 100 here says the page loads fast and is marked up correctly. It says nothing about whether the detector behind it is right, which is what the measured tables on the page are for.
- The hero's false-positive count is the held-out figure from results/holdout.json (held_out_combined, 18 folds, 3 false positives, precision 0.857, recall 1.000). The in-sample figure is shown beneath it on the page and is not the headline.
