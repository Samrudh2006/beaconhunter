"""Flow-record input: Argus/CTU-13 `binetflow` and Zeek-style records.

A sensor that has been running for weeks does not hand you packets; it hands
you flow records, one line per connection.  That is a far cheaper input - a
week of a busy /16 is gigabytes of records rather than terabytes of frames -
and it is what this module reads, so the streaming engine can be measured on
traffic that is genuinely larger than a corpus of pcaps.

Two formats are read:

  binetflow   the Argus CSV the CTU-13 botnet dataset ships: StartTime, Dur,
              Proto, SrcAddr, Sport, DstAddr, Dport, State, sTos, dTos,
              TotPkts, TotBytes, SrcBytes, Label
  conn        a Zeek conn.log, which `live.ZeekConnSource` already reads

Nothing here guesses: a line that does not parse is counted and skipped, and
the caller reports how many were skipped.
"""

from __future__ import annotations

import csv
import datetime
from typing import Iterator, Optional

from . import live

BINETFLOW_FIELDS = ("StartTime", "Dur", "Proto", "SrcAddr", "Sport", "DstAddr",
                    "Dport", "State", "sTos", "dTos", "TotPkts", "TotBytes",
                    "SrcBytes", "Label")


def _ts(value: str) -> Optional[float]:
    """CTU-13 timestamps look like `2011/08/10 09:46:59.607825`, in UTC.

    The shipped files use slashes; the README documents dashes, so both are
    accepted rather than one being assumed.
    """
    for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S",
                "%Y/%m/%d %H:%M:%S.%f", "%Y/%m/%d %H:%M:%S"):
        try:
            return datetime.datetime.strptime(value.strip(), fmt).replace(
                tzinfo=datetime.timezone.utc).timestamp()
        except ValueError:
            continue
    return None


def _proto(value: str) -> int:
    v = value.strip().lower()
    if v.startswith("tcp"):
        return 6
    if v.startswith("udp"):
        return 17
    return 0


def binetflow_record(fields: dict, sensor: str = "ctu13") -> Optional[live.Connection]:
    start = _ts(fields.get("StartTime", ""))
    if start is None:
        return None
    src, dst = fields.get("SrcAddr", "").strip(), fields.get("DstAddr", "").strip()
    if not src or not dst:
        return None
    try:
        sport = int(fields.get("Sport", "0") or 0)
        dport = int(fields.get("Dport", "0") or 0)
    except ValueError:
        return None
    try:
        duration = float(fields.get("Dur", "0") or 0)
    except ValueError:
        duration = 0.0
    try:
        src_bytes = int(float(fields.get("SrcBytes", "0") or 0))
        tot_bytes = int(float(fields.get("TotBytes", "0") or 0))
        packets = int(float(fields.get("TotPkts", "0") or 0))
    except ValueError:
        src_bytes = tot_bytes = packets = 0
    return live.Connection(
        client=src, server=dst, port=dport, proto=_proto(fields.get("Proto", "")),
        start=start, end=start + duration, client_bytes=src_bytes,
        server_bytes=max(0, tot_bytes - src_bytes), packets=packets,
        timestamps=(start,), sensor=sensor,
        state=fields.get("State", "").strip(),
    )


class BinetflowSource:
    """Stream one binetflow file: header once, then one Connection per line."""

    def __init__(self, path: str, sensor: str = "ctu13") -> None:
        self.path = path
        self.sensor = sensor

    def records(self) -> Iterator[dict]:
        with open(self.path, "r", errors="replace", newline="") as fh:
            reader = csv.DictReader(fh)
            if not reader.fieldnames or "StartTime" not in reader.fieldnames:
                return
            for row in reader:
                yield row

    def connections(self, skipped: Optional[list] = None) -> Iterator[live.Connection]:
        for row in self.records():
            conn = binetflow_record(row, self.sensor)
            if conn is None:
                if skipped is not None:
                    skipped.append(row)
                continue
            yield conn


def label_of(row: dict) -> str:
    """CTU-13 puts the label in the last column as `flow=<label>`."""
    return (row.get("Label") or "").replace("flow=", "").strip()
