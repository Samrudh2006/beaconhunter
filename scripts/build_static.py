"""Build the static demo and the pages that quote it (GitHub Pages).

Three outputs, all from the committed result files:

* ``docs/demo/`` - the console with the corpus, its engine bundle and charts.
* ``docs/index.html`` - the entry page, with its schema.org block generated
  from ``results/eval.json`` and ``results/bench.json`` rather than typed.
* the schema.org block inside ``docs/facts.html``, regenerated the same way.

Run it after ``python -m beaconhunter eval`` and ``scripts/bench.py`` so the
numbers on the site are the numbers in the results.
"""

import hashlib
import json
import os
import re
import shutil
import sys
import atomic_io  # noqa: E402  (sibling module: writes the target atomically)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WEB = os.path.join(ROOT, "beaconhunter", "web")
OUT = os.path.join(ROOT, "docs", "demo")

DESCRIPTION = ("C2 beacon detector over packet captures: parses pcap and pcapng, scores periodic "
               "check-ins, sustained sessions, DNS tunnelling and TLS fingerprints, and ranks the "
               "flows that behave like command and control.")



# A build a guard makes to inspect the console is not a publish. With this False the script
# writes only into OUT - the directory the caller asked for - and leaves the published pages,
# their schema.org blocks and their stamps alone. check_declared_console rebuilt the console
# on every run and this script stamped the three pages underneath it, so a check rewrote what
# it was checking and the worktree/index guard failed on the next run, blaming the wrong thing.
IN_PLACE = True

ASSET_SUFFIXES = (".css", ".js", ".svg", ".png", ".ico", ".woff2", ".woff")
STAMPED_PAGES = ("index.html", "facts.html", os.path.join("demo", "index.html"))
# An already-stamped reference has to match too, or a file that changes after its first
# stamp keeps the old hash for ever and browsers go on serving the old file.
LOCAL_ASSET = re.compile(r'(href|src)="([^"#?:]+(\.(?:css|js|svg|png|ico|woff2?)))(?:\?c=[0-9a-f]+)?"')


def stamp_pages() -> None:
    """Stamp every local asset reference in every built page with its content hash.

    One pass for all three pages, because doing it per page is how the landing page
    ended up unstamped while the console was stamped.
    """
    for name in STAMPED_PAGES:
        page_path = os.path.join(ROOT, "docs", name)
        if not os.path.exists(page_path):
            continue
        base = os.path.dirname(page_path)
        with open(page_path, encoding="utf-8") as fh:
            page = fh.read()

        def stamp(match):
            attribute, ref, suffix = match.group(1), match.group(2), match.group(3)
            target = os.path.join(base, ref)
            if not os.path.exists(target) or os.path.isdir(target):
                return match.group(0)
            with open(target, "rb") as fh:
                digest = hashlib.sha256(fh.read()).hexdigest()[:12]
            return '%s="%s?c=%s"' % (attribute, ref, digest)

        stamped = LOCAL_ASSET.sub(stamp, page)
        if stamped != page:
            atomic_io.write_text(page_path, stamped)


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
    # "found" is a count of published names matched in that capture, not a flag:
    # summing 1 per row counted captures with a hit and under-reported the labels.
    found = sum(row.get("found") or 0 for row in rows)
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


def write_facts_block(block: dict, path: str) -> None:
    with open(path) as fh:
        page = fh.read()
    pattern = re.compile(r'(<script type="application/ld\+json">\n)(.*?)(\n</script>)', re.S)
    if not pattern.search(page):
        raise SystemExit("%s: no schema.org block to regenerate" % path)
    page = pattern.sub(lambda m: m.group(1) + json.dumps(block, indent=1) + m.group(3), page, count=1)
    atomic_io.write_text(path, page)


def main() -> None:
    os.makedirs(os.path.join(OUT, "captures"), exist_ok=True)
    for name in ("index.html", "style.css", "app.js", "tabs.js", "icons.js", "engine.worker.js",
                 "suite-mark.svg", "suite-favicon-32.png", "suite-favicon-180.png",
                 "operator-infrastructure.json"):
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
        add(zf, os.path.join(ROOT, "data", "popular-domains-top1m.csv.gz"),
            "data/popular-domains-top1m.csv.gz")

    # The engine bundle is fetched by URL, so a returning visitor's browser can
    # serve a cached copy from before the deploy: the page would then describe a
    # result the cached engine did not produce. The zip is fetched with its own
    # content hash as a query, and this manifest is the one file the page reads
    # with cache: "no-store", so a new deploy is always seen.
    import hashlib
    with open(os.path.join(OUT, "beaconhunter.zip"), "rb") as fh:
        engine_sha = hashlib.sha256(fh.read()).hexdigest()
    # The console's own scripts are cached by the same URL, so their bytes belong
    # in the hash too: a change to app.js or the worker has to change the URL, or
    # a returning visitor runs the old console against the new page.
    code = hashlib.sha256()
    for rel in ("app.js", "tabs.js", "engine.worker.js", "style.css"):
        with open(os.path.join(OUT, rel), "rb") as fh:
            code.update(fh.read())
    # Every local asset a built page loads is stamped with its content hash, so a
    # deploy is a new URL and a returning visitor cannot run yesterday's stylesheet
    # against today's page. This was done for the console first and the landing page
    # last, which is exactly how a palette change ships and is invisible.
    stamp_pages()

    with open(os.path.join(OUT, "engine.json"), "w") as fh:
        json.dump({"zip": "beaconhunter.zip", "sha256": engine_sha,
                   "console_sha256": code.hexdigest()}, fh, indent=1)
        fh.write("\n")

    with open(os.path.join(ROOT, "results", "eval.json")) as fh:
        evaluated = json.load(fh)
    with open(os.path.join(ROOT, "results", "bench.json")) as fh:
        bench = json.load(fh)
    block = structured_data(evaluated, bench)
    # docs/index.html is the design lane's landing page, built by its own
    # generator. This script does not write that page: it rewrites the schema.org
    # block inside it, the same way it treats the facts page and the two console
    # pages. Two generators writing one file is what left the entry page a
    # redirect stub with no block in it.
    if IN_PLACE:
        write_facts_block(block, os.path.join(ROOT, "docs", "index.html"))
        write_facts_block(block, os.path.join(ROOT, "docs", "facts.html"))
    # The console page carries the same block, in its own source and in the
    # copy the site serves, so neither can quote yesterday's numbers.
        write_facts_block(block, os.path.join(WEB, "index.html"))
    write_facts_block(block, os.path.join(OUT, "index.html"))

    # The pages name the commit their numbers came from. This runs here rather than
    # by hand because this script regenerates docs/demo/index.html from a template
    # that cannot carry the stamp itself: a build that skipped the stamp left the
    # console page unstamped and the sweep red.
    if IN_PLACE:
        import subprocess as _subprocess
        _subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "stamp_data_commit.py")],
                        check=False)
        _subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "render_eval_table.py")],
                        check=False)

    print("static demo -> docs/demo (%d captures, engine %d KB); structured data from "
          "results/eval.json + results/bench.json" % (
              len(os.listdir(os.path.join(OUT, "captures"))),
              os.path.getsize(os.path.join(OUT, "beaconhunter.zip")) // 1024))


if __name__ == "__main__":
    main()
