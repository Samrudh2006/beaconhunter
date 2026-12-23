"""Build the static demo and the pages that quote it (GitHub Pages).

Three outputs, all from the committed result files:

* ``docs/demo/`` - the console with the corpus, its engine bundle and charts.
* ``docs/index.html`` - the entry page, with its schema.org block generated
  from ``results/eval.json`` and ``results/bench.json`` rather than typed.
* the schema.org block inside ``docs/facts.html``, regenerated the same way.

Run it after ``python -m beaconhunter eval`` and ``scripts/bench.py`` so the
numbers on the site are the numbers in the results.
"""

import json
import os
import re
import shutil

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WEB = os.path.join(ROOT, "beaconhunter", "web")
OUT = os.path.join(ROOT, "docs", "demo")

DESCRIPTION = ("C2 beacon detector over packet captures: parses pcap and pcapng, scores periodic "
               "check-ins, sustained sessions, DNS tunnelling and TLS fingerprints, and ranks the "
               "flows that behave like command and control.")

INDEX_PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<title>BeaconHunter - live demo</title>
<meta http-equiv="refresh" content="0; url=./demo/">
<link rel="canonical" href="./demo/">
<meta name="description" content="{description}">
<meta property="og:type" content="website">
<meta property="og:title" content="BeaconHunter - C2 detection over packet captures">
<meta property="og:description" content="{description}">
<meta property="og:url" content="https://samrudh2006.github.io/beaconhunter/">
<meta property="og:image" content="https://samrudh2006.github.io/beaconhunter/og.png">
<meta property="og:image:width" content="1200">
<meta property="og:image:height" content="630">
<meta property="og:image:type" content="image/png">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:title" content="BeaconHunter - C2 detection over packet captures">
<meta name="twitter:description" content="{description}">
<meta name="twitter:image" content="https://samrudh2006.github.io/beaconhunter/og.png">
<link rel="alternate" type="text/plain" href="./llms.txt" title="llms.txt">
<style>body{{background:#0b0f14;color:#dbe4ee;font:14px system-ui;display:grid;place-items:center;height:100vh;margin:0}}a{{color:#2dd4bf}}</style>
<script type="application/ld+json">
{jsonld}
</script>
</head><body><p>Opening the BeaconHunter demo... <a href="./demo/">continue</a></p></body></html>
"""


def _external_property() -> dict | None:
    """The external-capture figure, only when a committed result file backs it.

    The facts page reports how many published C2 names the tool found on
    captures outside the corpus. That number is real, but nothing committed
    records it: scripts/external_check.py prints its result and keeps no file.
    A number in structured data has to come from a file, so this property is
    emitted only when results/external.json exists - the shape external_check.py
    writes with --json - and the facts page keeps the figure in its visible
    table either way.
    """
    path = os.path.join(ROOT, "results", "external.json")
    if not os.path.exists(path):
        return None
    with open(path) as fh:
        rows = json.load(fh)
    found = sum(1 for row in rows if row.get("found"))
    labels = sum(len(row.get("labels") or []) for row in rows)
    if not labels:
        return None
    return {"@type": "PropertyValue", "name": "External captures, published names found",
            "value": "%d of %d" % (found, labels)}


def structured_data(evaluated: dict, bench: dict) -> dict:
    """The schema.org block, every number read from a committed result file."""
    combined = evaluated["combined"]
    totals = bench["totals"]
    block = {
        "@context": "https://schema.org",
        "@type": "SoftwareApplication",
        "name": "BeaconHunter",
        "description": DESCRIPTION,
        "url": "https://samrudh2006.github.io/beaconhunter/",
        "codeRepository": "https://github.com/Samrudh2006/beaconhunter",
        "license": "https://opensource.org/licenses/MIT",
        "programmingLanguage": "Python",
        "applicationCategory": "SecurityApplication",
        "applicationSubCategory": "SOC analyst tool",
        "operatingSystem": "Linux, macOS, Windows",
        "isAccessibleForFree": True,
        "author": {"@type": "Person", "name": "Samrudh Dwivedula",
                   "url": "https://github.com/Samrudh2006"},
        "sameAs": ["https://dev.to/dwivedula_samrudh_e8cad8d/beaconhunter-measuring-c2-beacon-"
                   "detection-on-18-captures-then-checking-whether-the-number-48pg",
                   "https://samrudh2006.github.io/soc-suite/"],
        "additionalProperty": [
            {"@type": "PropertyValue", "name": "Captures evaluated",
             "value": str(len(evaluated["captures"]))},
            {"@type": "PropertyValue", "name": "Packets parsed", "value": str(totals["packets"])},
            {"@type": "PropertyValue", "name": "Flows parsed", "value": str(totals["flows"])},
            {"@type": "PropertyValue", "name": "Labelled C2 endpoints found",
             "value": "%d of %d" % (combined["endpoints_matched"], combined["endpoints_total"])},
            {"@type": "PropertyValue", "name": "Combined precision",
             "value": "%.3f" % combined["precision"]},
            {"@type": "PropertyValue", "name": "Combined recall",
             "value": "%.3f" % combined["recall"]},
            {"@type": "PropertyValue", "name": "Malware captures detected",
             "value": "%d of %d" % (combined["captures_detected"], combined["malware_captures"])},
            {"@type": "PropertyValue", "name": "Throughput megabytes per second",
             "value": "%.1f" % totals["megabytes_per_second"]},
        ],
        "subjectOf": {
            "@type": "TechArticle",
            "url": "https://samrudh2006.github.io/soc-suite/docs/reports/beaconhunter-technical-report.pdf",
            "name": "BeaconHunter technical report (PDF)",
        },
    }
    external = _external_property()
    if external is not None:
        block["additionalProperty"].insert(6, external)
    return block


def write_index(block: dict) -> None:
    page = INDEX_PAGE.format(description=DESCRIPTION,
                             jsonld=json.dumps(block, indent=1))
    with open(os.path.join(ROOT, "docs", "index.html"), "w") as fh:
        fh.write(page)


def write_facts_block(block: dict, path: str) -> None:
    with open(path) as fh:
        page = fh.read()
    pattern = re.compile(r'(<script type="application/ld\+json">\n)(.*?)(\n</script>)', re.S)
    if not pattern.search(page):
        raise SystemExit("%s: no schema.org block to regenerate" % path)
    page = pattern.sub(lambda m: m.group(1) + json.dumps(block, indent=1) + m.group(3), page, count=1)
    with open(path, "w") as fh:
        fh.write(page)


def main() -> None:
    os.makedirs(os.path.join(OUT, "captures"), exist_ok=True)
    for name in ("index.html", "style.css", "app.js", "icons.js", "engine.worker.js",
                 "suite-mark.svg", "suite-favicon-32.png", "suite-favicon-180.png"):
        shutil.copy(os.path.join(WEB, name), os.path.join(OUT, name))
    for name in ("index.json", "eval.json"):
        src = os.path.join(ROOT, "results", name)
        if os.path.exists(src):
            shutil.copy(src, os.path.join(OUT, name))
    chart_dir = os.path.join(ROOT, "docs", "charts")
    if os.path.isdir(chart_dir):
        os.makedirs(os.path.join(OUT, "charts"), exist_ok=True)
        for root, _dirs, files in os.walk(chart_dir):
            rel = os.path.relpath(root, chart_dir)
            dest = os.path.join(OUT, "charts") if rel == "." else os.path.join(OUT, "charts", rel)
            os.makedirs(dest, exist_ok=True)
            for name in files:
                if name.endswith(".svg"):
                    shutil.copy(os.path.join(root, name), os.path.join(dest, name))
    cap_dir = os.path.join(ROOT, "results", "captures")
    for name in os.listdir(cap_dir):
        if name.endswith(".json"):
            shutil.copy(os.path.join(cap_dir, name), os.path.join(OUT, "captures", name))
    # Engine bundle for the in-browser Pyodide run.
    import zipfile
    pkg = os.path.join(ROOT, "beaconhunter")
    # Byte-identical on every checkout: a plain write() records each file's
    # mtime, so the same sources produced a different bundle in every clone and
    # a rebuild always left the tree dirty. Fixed timestamps and attributes make
    # the bundle a function of the file bytes alone.
    def add(zf, path, arcname):
        info = zipfile.ZipInfo(arcname, date_time=(1980, 1, 1, 0, 0, 0))
        info.compress_type = zipfile.ZIP_DEFLATED
        info.external_attr = 0o644 << 16
        with open(path, "rb") as fh:
            zf.writestr(info, fh.read())

    with zipfile.ZipFile(os.path.join(OUT, "beaconhunter.zip"), "w", zipfile.ZIP_DEFLATED) as zf:
        for name in sorted(os.listdir(pkg)):
            if name.endswith(".py"):
                add(zf, os.path.join(pkg, name), "beaconhunter/" + name)
        add(zf, os.path.join(ROOT, "data", "popular-domains-top100k.csv"),
            "data/popular-domains-top100k.csv")

    with open(os.path.join(ROOT, "results", "eval.json")) as fh:
        evaluated = json.load(fh)
    with open(os.path.join(ROOT, "results", "bench.json")) as fh:
        bench = json.load(fh)
    block = structured_data(evaluated, bench)
    write_index(block)
    write_facts_block(block, os.path.join(ROOT, "docs", "facts.html"))
    # The console page carries the same block, in its own source and in the
    # copy the site serves, so neither can quote yesterday's numbers.
    write_facts_block(block, os.path.join(WEB, "index.html"))
    write_facts_block(block, os.path.join(OUT, "index.html"))

    print("static demo -> docs/demo (%d captures, engine %d KB); structured data from "
          "results/eval.json + results/bench.json" % (
              len(os.listdir(os.path.join(OUT, "captures"))),
              os.path.getsize(os.path.join(OUT, "beaconhunter.zip")) // 1024))


if __name__ == "__main__":
    main()
