#!/usr/bin/env python3
"""Scan the malware-traffic-analysis archive for captures whose labels matter.

Growing the corpus needs a candidate list, not an afternoon of clicking. This
walks a year index, opens each day's post, downloads the publisher's own IOC zip
with the publisher's password, reads the addresses out of it, and reports which
of them sit on a telemetry ASN - the case the corpus is missing.

Labels are the publisher's: the addresses come from the IOC file the post ships,
so `label_source` for anything this produces is `publisher`, not `derived`.

Politeness is enforced here rather than promised: one request per second, a
User-Agent that names the repository, and the zip password carried as data
(`infected_<YYYYMMDD>`, the scheme the site's about page documents).

    python tools/mta_scan.py --year 2024 --out /tmp/mta-2024.json
    python tools/mta_scan.py --year 2024 --limit 5      # a quick look
"""

from __future__ import annotations

import argparse
import bisect
import gzip
import io
import json
import os
import re
import time
import urllib.request
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SITE = "https://www.malware-traffic-analysis.net"
UA = {"User-Agent": "beaconhunter/1.0 (+https://github.com/Samrudh2006/beaconhunter; polite 1 req/s)"}
IPV4 = re.compile(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b")
_last = [0.0]


def get(url: str) -> bytes:
    wait = 1.0 - (time.time() - _last[0])
    if wait > 0:
        time.sleep(wait)
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=180) as resp:
        body = resp.read()
    _last[0] = time.time()
    return body


def asn_table(path: str):
    ranges = []
    with gzip.open(path, "rt") as fh:
        for line in fh:
            parts = line.rstrip("\n").split("\t")
            if len(parts) < 4:
                continue
            try:
                ranges.append((int(parts[0]), int(parts[1]), int(parts[2]), parts[3]))
            except ValueError:
                continue
    ranges.sort()
    starts = [r[0] for r in ranges]

    def lookup(ip: str):
        try:
            value = int.from_bytes(bytes(int(o) for o in ip.split(".")), "big")
        except Exception:
            return 0, ""
        i = bisect.bisect_right(starts, value) - 1
        if i >= 0 and ranges[i][0] <= value <= ranges[i][1]:
            return ranges[i][2], ranges[i][3]
        return 0, ""

    return lookup


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--year", default="2026")
    ap.add_argument("--limit", type=int, default=0, help="stop after N day-pages")
    ap.add_argument("--out", default=None)
    ap.add_argument("--asn-table", default=os.path.join(ROOT, "data", "ip2asn-v4.tsv.gz"))
    args = ap.parse_args()

    from beaconhunter import asn as asnmod  # noqa: E402 - needs ROOT on sys.path

    lookup = asn_table(args.asn_table)
    index = get("%s/%s/index.html" % (SITE, args.year)).decode("utf-8", "ignore")
    days = []
    for m in re.finditer(r'href="(\d{2}/\d{2}/index\.html)"', index):
        if m.group(1) not in days:
            days.append(m.group(1))
    if args.limit:
        days = days[:args.limit]
    print("%d day-pages in %s" % (len(days), args.year))

    out = []
    for day in days:
        month, dom = day[:2], day[3:5]
        base = "%s/%s/%s/%s/" % (SITE, args.year, month, dom)
        date = "%s-%s-%s" % (args.year, month, dom)
        record = {"day": date, "post": base + "index.html", "ips": [], "telemetry": []}
        try:
            page = get(base + "index.html").decode("utf-8", "ignore")
        except Exception as exc:  # noqa: BLE001 - reported per day, not fatal
            record["error"] = str(exc)
            out.append(record)
            continue
        ioc_links = [h for h in re.findall(r'href="([^"]+\.zip)"', page) if "ioc" in h.lower()]
        if not ioc_links:
            out.append(record)
            continue
        try:
            blob = get(base + ioc_links[0])
            with zipfile.ZipFile(io.BytesIO(blob)) as zf:
                text = "".join(zf.read(n, pwd=("infected_" + date.replace("-", "")).encode())
                               .decode("utf-8", "ignore") for n in zf.namelist())
        except Exception as exc:  # noqa: BLE001
            record["error"] = "ioc zip: %s" % exc
            out.append(record)
            continue
        record["ips"] = sorted(set(IPV4.findall(text)))
        record["telemetry"] = [{"ip": ip, "asn": lookup(ip)[0], "country": lookup(ip)[1]}
                               for ip in record["ips"] if lookup(ip)[0] in asnmod.TELEMETRY_ASNS]
        out.append(record)
        print("  %s: %d labelled, %d on a telemetry ASN" % (date, len(record["ips"]), len(record["telemetry"])))

    with_telemetry = [r for r in out if r["telemetry"]]
    summary = {"year": args.year, "days": len(out),
               "days_with_iocs": sum(1 for r in out if r["ips"]),
               "labelled_ips": sum(len(r["ips"]) for r in out),
               "days_with_a_telemetry_asn_label": len(with_telemetry)}
    print(json.dumps(summary, indent=1))
    if args.out:
        json.dump({"summary": summary, "days": out}, open(args.out, "w"), indent=1)
        print("wrote", args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
