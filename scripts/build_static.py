"""Build the static demo (GitHub Pages) from the measured results."""

import json
import os
import shutil

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WEB = os.path.join(ROOT, "beaconhunter", "web")
OUT = os.path.join(ROOT, "docs", "demo")


def main() -> None:
    os.makedirs(os.path.join(OUT, "captures"), exist_ok=True)
    for name in ("index.html", "style.css", "app.js", "icons.js", "engine.worker.js"):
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
    with zipfile.ZipFile(os.path.join(OUT, "beaconhunter.zip"), "w", zipfile.ZIP_DEFLATED) as zf:
        for name in sorted(os.listdir(pkg)):
            if name.endswith(".py"):
                zf.write(os.path.join(pkg, name), "beaconhunter/" + name)
        zf.write(os.path.join(ROOT, "data", "popular-domains-top100k.csv"),
                 "data/popular-domains-top100k.csv")
    print("static demo -> docs/demo (%d captures, engine %d KB)" % (
        len(os.listdir(os.path.join(OUT, "captures"))),
        os.path.getsize(os.path.join(OUT, "beaconhunter.zip")) // 1024))


if __name__ == "__main__":
    main()
