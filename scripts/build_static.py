"""Build the static demo (GitHub Pages) from the measured results."""

import json
import os
import shutil

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WEB = os.path.join(ROOT, "beaconhunter", "web")
OUT = os.path.join(ROOT, "docs", "demo")


def main() -> None:
    os.makedirs(os.path.join(OUT, "captures"), exist_ok=True)
    for name in ("index.html", "style.css", "app.js"):
        shutil.copy(os.path.join(WEB, name), os.path.join(OUT, name))
    for name in ("index.json", "eval.json"):
        src = os.path.join(ROOT, "results", name)
        if os.path.exists(src):
            shutil.copy(src, os.path.join(OUT, name))
    cap_dir = os.path.join(ROOT, "results", "captures")
    for name in os.listdir(cap_dir):
        if name.endswith(".json"):
            shutil.copy(os.path.join(cap_dir, name), os.path.join(OUT, "captures", name))
    print("static demo -> docs/demo (%d captures)" % len(os.listdir(os.path.join(OUT, "captures"))))


if __name__ == "__main__":
    main()
