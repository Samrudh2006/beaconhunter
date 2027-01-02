"""The demo zip has to be the code at the commit it ships with.

docs/demo/beaconhunter.zip is what a visitor's browser downloads and runs: it is
the engine the page executes through Pyodide. It is built from the package by
scripts/build_static.py, and until this guard existed nothing compared it with
the files in the repository, so it drifted: at one commit the zip carried a
beacon.py whose bytes were not the beacon.py at that commit. The code was the
same; the comment above it was not. That is still a false provenance claim for
anyone who downloads the artefact and compares it with the source.

This compares every file in the zip with the tracked file at the same path, by
content, and fails on any difference in either direction - a file that differs,
a file the zip is missing, or a file the zip carries that the repository does
not. The remedy is always `python3 scripts/build_static.py`.

    python3 scripts/check_demo_zip.py
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import re
import subprocess
import sys
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ZIP = os.path.join(ROOT, "docs", "demo", "beaconhunter.zip")


def tracked() -> list[str]:
    out = subprocess.run(["git", "-C", ROOT, "ls-files"], capture_output=True, text=True, check=True).stdout
    return [line for line in out.split("\n") if line]


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def main() -> int:
    if shutil.which("git") is None:
        # git is the instrument this guard reads the repository with. Without it the guard
        # has not looked, so it cannot decide: 3, with the reason named, rather than a
        # traceback the aggregate would have to guess at.
        print("cannot decide: git is not on PATH, so this guard cannot look")
        return 3
    if not os.path.exists(ZIP):
        print("the demo zip is missing; run scripts/build_static.py")
        return 1
    files = set(tracked())
    problems = []
    compared = 0
    with zipfile.ZipFile(ZIP) as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            name = info.filename
            if not name.startswith("beaconhunter/"):
                continue
            if name not in files:
                problems.append("%s is in the zip but not tracked in the repository" % name)
                continue
            with open(os.path.join(ROOT, name), "rb") as fh:
                on_disk = fh.read()
            if digest(zf.read(info)) != digest(on_disk):
                problems.append("%s inside the zip is not the file in the repository" % name)
            compared += 1
    if compared == 0:
        problems.append("the zip carries no beaconhunter/ files to compare")
    # The engine is fetched by content hash so a returning visitor cannot run a
    # cached bundle against a fresh page. That only holds if the manifest carries
    # the hash of the zip actually shipped, and if both sides use it.
    manifest = os.path.join(ROOT, "docs", "demo", "engine.json")
    if not os.path.exists(manifest):
        problems.append("docs/demo/engine.json is missing; run scripts/build_static.py")
    else:
        with open(manifest, encoding="utf-8") as fh:
            meta = json.load(fh)
        with open(ZIP, "rb") as fh:
            shipped = digest(fh.read())
        code = hashlib.sha256()
        for rel in ("app.js", "tabs.js", "engine.worker.js", "style.css"):
            with open(os.path.join(ROOT, "docs", "demo", rel), "rb") as fh:
                code.update(fh.read())
        if meta.get("console_sha256") != code.hexdigest():
            problems.append("engine.json's console hash is not the console it ships with")
        if meta.get("sha256") != shipped:
            problems.append("engine.json says the bundle is %s..., the shipped zip is %s..."
                            % (str(meta.get("sha256"))[:12], shipped[:12]))
    # The worker's rarity list has to be a file the bundle actually carries. It
    # named a path the zip does not contain, so the browser engine silently ran
    # with no name list while the CLI ran with a million names.
    with open(os.path.join(ROOT, "beaconhunter", "web", "engine.worker.js"), encoding="utf-8") as fh:
        worker = fh.read()
    with zipfile.ZipFile(ZIP) as zf:
        packed = set(zf.namelist())
    for match in re.finditer(r"load_popular_domains\('([^']+)'\)", worker):
        rel = match.group(1).replace("/tmp/bh/", "")
        if rel not in packed:
            problems.append("the worker loads %s, which is not in the zip" % match.group(1))
    for rel, needle in (("beaconhunter/web/app.js", 'cache: "no-store"'),
                        ("beaconhunter/web/engine.worker.js", 'searchParams.get("z")')):
        path = os.path.join(ROOT, rel)
        with open(path, encoding="utf-8") as fh:
            if needle not in fh.read():
                problems.append("%s no longer uses the engine hash (%s missing)" % (rel, needle))
    if problems:
        for line in problems:
            print("drift: %s" % line)
        print("rebuild with: python3 scripts/build_static.py")
        return 1
    print("demo zip matches the repository: %d files compared by content" % compared)
    return 0


if __name__ == "__main__":
    sys.exit(main())
