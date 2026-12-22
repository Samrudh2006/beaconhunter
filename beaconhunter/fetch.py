"""Download the public captures and intel tables the project is measured on.

Everything here is fetched from the original publisher.  The two tables the
committed defaults point at are re-hosted in `data/` so that the published
numbers reproduce with no network access; `fetch-intel` rebuilds both of them
from their publishers, byte for byte.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import urllib.request
import zipfile

UA = {"User-Agent": "beaconhunter/1.0 (+research; contact: repo owner)"}


def _get(url: str, dest: str) -> None:
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=120) as resp, open(dest, "wb") as fh:
        fh.write(resp.read())


def intel(dest: str = "data") -> None:
    os.makedirs(dest, exist_ok=True)
    print("Tranco top-1M ...")
    tmp = os.path.join(dest, "tranco.csv.zip")
    _get("https://tranco-list.eu/top-1m.csv.zip", tmp)
    with zipfile.ZipFile(tmp) as zf:
        name = zf.namelist()[0]
        with zf.open(name) as src, open(os.path.join(dest, "tranco-top1m.csv"), "wb") as out:
            for _i, line in enumerate(src):
                out.write(line)
    with zipfile.ZipFile(tmp) as zf:
        name = zf.namelist()[0]
        with zf.open(name) as src, open(os.path.join(dest, "popular-domains-top100k.csv"), "wb") as out:
            for i, line in enumerate(src):
                if i >= 100000:
                    break
                out.write(line)
    os.remove(tmp)
    print("  data/tranco-top1m.csv (all 1,000,000 rows)")
    print("  data/popular-domains-top100k.csv (top 100,000 rows, the committed default)")

    print("abuse.ch JA3 blocklist ...")
    _get("https://sslbl.abuse.ch/blacklist/ja3_fingerprints.csv", os.path.join(dest, "ja3-blocklist.csv"))
    print("  data/ja3-blocklist.csv")

    print("iptoasn IPv4 table ...")
    _get("https://iptoasn.com/data/ip2asn-v4-u32.tsv.gz", os.path.join(dest, "ip2asn-v4.tsv.gz"))
    print("  data/ip2asn-v4.tsv.gz")


def _download_url(entry: dict) -> tuple[str, str]:
    """Return (url, zip_password) for a manifest entry."""
    src = entry["source"]
    if "malware-traffic-analysis.net" in src:
        base = src.rsplit("/", 1)[0]
        parts = base.rstrip("/").split("/")
        date = "".join(parts[-3:])
        return "%s/%s.zip" % (base, entry["file"]), "infected_" + date
    if "github.com" in src and "/blob/" in src:
        return src.replace("github.com", "raw.githubusercontent.com").replace("/blob/", "/"), ""
    return src, ""


def captures(manifest_path: str = "data/manifest.json", dest: str = "captures", only: list[str] | None = None) -> None:
    with open(manifest_path) as fh:
        manifest = json.load(fh)
    os.makedirs(dest, exist_ok=True)
    for entry in manifest["captures"]:
        if only and entry["id"] not in only:
            continue
        target = os.path.join(dest, entry["file"])
        if os.path.exists(target):
            print("have  %s" % entry["file"])
            continue
        url, password = _download_url(entry)
        if entry.get("download"):
            url = entry["download"]
        if not url.endswith(".zip"):
            print("fetch %s" % url)
            try:
                _get(url, target)
                print("  -> %s" % entry["file"])
            except Exception as exc:  # noqa: BLE001
                print("  failed: %s" % exc, file=sys.stderr)
            continue
        archive = os.path.join(dest, entry["file"] + ".zip")
        print("fetch %s" % url)
        try:
            _get(url, archive)
        except Exception as exc:  # noqa: BLE001 - report and continue
            print("  failed: %s" % exc, file=sys.stderr)
            continue
        try:
            with zipfile.ZipFile(archive) as zf:
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    data = zf.read(info, pwd=password.encode() if password else None)
                    out = os.path.join(dest, os.path.basename(info.filename))
                    with open(out, "wb") as fh:
                        fh.write(data)
                    if out.endswith((".pcap", ".pcapng")):
                        print("  -> %s" % os.path.basename(out))
        finally:
            os.remove(archive)
