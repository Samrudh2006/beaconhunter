"""Sensor alert input: Suricata EVE JSON.

A capture is not the only thing a network produces. Where Suricata is already
running, its `eve.json` is one JSON object per line and every alert in it is a
signature that matched bytes on the wire. This module reads that file so the
detections a sensor already made can be reported next to the ones this engine
scores itself, and so the gap between the two is visible rather than assumed.

The gap is real and it has a shape: an alert whose EVE record carries no
app-layer object (`http`, `dns`, `tls`, `smtp`, `fileinfo`) is a protocol this
engine's packet path never parses. Reading the sensor's output is the only way
to see it.

Nothing here guesses: a line that does not parse is counted and skipped, and the
caller reports how many were skipped.
"""

from __future__ import annotations

import json
from typing import Iterator, Optional

APP_LAYER_KEYS = ("http", "dns", "tls", "smtp", "ftp", "fileinfo", "ssh", "smb",
                  "dcerpc", "rdp", "quic")


def alert_record(event: dict) -> Optional[dict]:
    """One EVE alert as a plain record, or None when the line is not an alert."""
    if not isinstance(event, dict) or event.get("event_type") != "alert":
        return None
    alert = event.get("alert") or {}
    signature = alert.get("signature")
    if not signature:
        return None
    return {
        "timestamp": event.get("timestamp"),
        "signature": signature,
        "signature_id": alert.get("signature_id"),
        "category": alert.get("category"),
        "severity": alert.get("severity"),
        "action": alert.get("action"),
        "src_ip": event.get("src_ip"),
        "src_port": event.get("src_port"),
        "dest_ip": event.get("dest_ip"),
        "dest_port": event.get("dest_port"),
        "proto": event.get("proto"),
        "app_proto": event.get("app_proto"),
        "flow_id": event.get("flow_id"),
        "pcap_cnt": event.get("pcap_cnt"),
        "has_app_layer": any(key in event for key in APP_LAYER_KEYS),
    }


def alerts(path: str, skipped: Optional[list] = None) -> Iterator[dict]:
    """Every alert in an EVE file, in file order."""
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                if skipped is not None:
                    skipped.append(line[:120])
                continue
            record = alert_record(event)
            if record is not None:
                yield record


def summarise(path: str, example_signature: Optional[str] = None) -> dict:
    """Counts over one EVE file, plus the first alert matching `example_signature`.

    `without_app_layer` is the number that matters: each of those alerts is a
    detection on traffic this engine's packet path has no parser for.
    """
    skipped: list[str] = []
    lines = 0
    total = 0
    without_app_layer = 0
    signatures: dict[str, int] = {}
    protocols: dict[str, int] = {}
    example = None
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            stripped = line.strip()
            if not stripped:
                continue
            lines += 1
            try:
                event = json.loads(stripped)
            except json.JSONDecodeError:
                skipped.append(stripped[:120])
                continue
            record = alert_record(event)
            if record is None:
                continue
            total += 1
            signatures[record["signature"]] = signatures.get(record["signature"], 0) + 1
            key = record["app_proto"] or record["proto"] or "unknown"
            protocols[key] = protocols.get(key, 0) + 1
            if not record["has_app_layer"]:
                without_app_layer += 1
            if example is None and example_signature and example_signature in record["signature"]:
                example = record
    return {
        "file": path,
        "lines": lines,
        "alerts": total,
        "alerts_without_app_layer": without_app_layer,
        "distinct_signatures": len(signatures),
        "top_signatures": sorted(signatures.items(), key=lambda kv: -kv[1])[:10],
        "app_protocols": dict(sorted(protocols.items(), key=lambda kv: -kv[1])[:10]),
        "skipped_lines": len(skipped),
        "example": example,
    }
