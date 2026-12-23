"""Findings into cases, and what an analyst decides remembered.

A finding list is not a workflow. The three things an analyst needs after the
alert are: take it into a case, move the case, and make the decision stick. The
third one is the one this module exists for - an analyst who marks a destination
benign should not see it again tomorrow, and the suppression should be attached
to the host that produced it rather than to a global list, because the same
address can be benign from one host and an intrusion from another.

Storage is a single JSON file, written atomically, with no server and no
database: a sensor that has Python has this. Every record carries who decided,
when, and why, because a suppression with no reason is a hole in the detection
that nobody can audit later.

  beaconhunter case list --store cases.json
  beaconhunter case mark --id <finding> --state benign --reason "vendor update endpoint" --by sam
  beaconhunter analyze capture.pcap --suppress cases.json

The suppression key is (sensor, client, server, port) - the exact endpoint on
the exact host. `scope` can widen it to the host alone (any destination) for a
host that is known-good, and the record says which scope was used.
"""

from __future__ import annotations

import json
import os
import tempfile
import time
from dataclasses import dataclass, field, asdict
from typing import Iterable, Optional

STATES = ("new", "triaged", "escalated", "benign", "closed")
SCOPES = ("endpoint", "host")


def _atomic_write(path: str, payload: dict) -> None:
    directory = os.path.dirname(os.path.abspath(path)) or "."
    os.makedirs(directory, exist_ok=True)
    handle = tempfile.NamedTemporaryFile("w", dir=directory, delete=False,
                                         suffix=".tmp", encoding="utf-8")
    try:
        json.dump(payload, handle, indent=1, sort_keys=True)
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())
    finally:
        handle.close()
    os.replace(handle.name, path)


@dataclass
class Case:
    id: str
    sensor: str
    client: str
    server: str
    port: int
    score: float
    state: str = "new"
    reason: str = ""
    by: str = ""
    updated: str = ""
    created: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


class Store:
    """Cases and suppressions in one file, so a decision and its audit sit together."""

    def __init__(self, path: str = "cases.json") -> None:
        self.path = path
        self.cases: dict[str, Case] = {}
        self.suppressions: list[dict] = []
        self.load()

    # -- persistence ---------------------------------------------------
    def load(self) -> None:
        if not os.path.exists(self.path):
            return
        with open(self.path, "r", encoding="utf-8") as fh:
            payload = json.load(fh)
        self.cases = {c["id"]: Case(**c) for c in payload.get("cases", [])}
        self.suppressions = payload.get("suppressions", [])

    def save(self) -> None:
        _atomic_write(self.path, {
            "version": 1,
            "cases": [c.to_dict() for c in sorted(self.cases.values(), key=lambda c: c.created)],
            "suppressions": self.suppressions,
        })

    # -- cases ---------------------------------------------------------
    def open_case(self, finding: dict, *, by: str = "", reason: str = "") -> Case:
        now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        case = Case(
            id=finding.get("id") or "%s|%s|%s|%s" % (finding.get("sensor", "local"),
                                                     finding.get("client", ""),
                                                     finding.get("server", ""),
                                                     finding.get("server_port", 0)),
            sensor=finding.get("sensor", "local"),
            client=finding.get("client", ""),
            server=finding.get("server", ""),
            port=int(finding.get("server_port", finding.get("port", 0)) or 0),
            score=float(finding.get("score", 0.0)),
            state="new", reason=reason, by=by, updated=now, created=now)
        self.cases[case.id] = case
        self.save()
        return case

    def resolve(self, needle: str) -> str:
        """The case id an analyst meant by a fragment of it.

        A case id is capture|client|server|port and runs past seventy
        characters, so the table truncates it and nobody retypes it. `case
        mark --id 109.172.91.23` should find the case whose server that is;
        a fragment that matches more than one case is an error naming them,
        not a guess.
        """
        if needle in self.cases:
            return needle
        matches = [case_id for case_id in self.cases if needle in case_id]
        if len(matches) == 1:
            return matches[0]
        if not matches:
            raise KeyError("no case matches %r" % needle)
        raise KeyError("%r matches %d cases: %s" % (needle, len(matches),
                                                   ", ".join(sorted(matches)[:6])))

    def set_state(self, case_id: str, state: str, *, by: str = "", reason: str = "",
                  scope: str = "endpoint") -> Case:
        if state not in STATES:
            raise ValueError("unknown state %r; expected one of %s" % (state, ", ".join(STATES)))
        if scope not in SCOPES:
            raise ValueError("unknown scope %r; expected one of %s" % (scope, ", ".join(SCOPES)))
        case = self.cases.get(case_id)
        if case is None:
            raise KeyError("no case %s" % case_id)
        case.state = state
        case.reason = reason or case.reason
        case.by = by or case.by
        case.updated = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        if state == "benign":
            self.suppress(case.sensor, case.client, case.server, case.port,
                          reason=case.reason, by=case.by, scope=scope, persist=False)
        self.save()
        return case

    # -- suppressions --------------------------------------------------
    def suppress(self, sensor: str, client: str, server: str, port: int, *,
                 reason: str, by: str, scope: str = "endpoint",
                 persist: bool = True) -> dict:
        """Remember a decision. Persists by default: a suppression that is not
        written is forgotten by the next run, which is the failure this module
        exists to prevent."""
        record = {
            "sensor": sensor, "client": client, "server": server, "port": int(port),
            "scope": scope, "reason": reason, "by": by,
            "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
        self.suppressions = [s for s in self.suppressions
                             if not (s["sensor"] == sensor and s["client"] == client
                                     and s["server"] == server and s["port"] == int(port))]
        self.suppressions.append(record)
        if persist:
            self.save()
        return record

    def is_suppressed(self, sensor: str, client: str, server: str, port: int) -> Optional[dict]:
        for record in self.suppressions:
            if record["sensor"] != sensor or record["client"] != client:
                continue
            if record["scope"] == "host":
                return record
            if record["server"] == server and record["port"] == int(port):
                return record
        return None

    def filter(self, findings: Iterable[dict], sensor: str = None) -> tuple[list, list]:
        """Split findings into (kept, suppressed) without mutating the input."""
        kept, suppressed = [], []
        for finding in findings:
            record = self.is_suppressed(sensor or finding.get("sensor", "local"),
                                        finding.get("client", ""), finding.get("server", ""),
                                        int(finding.get("server_port", finding.get("port", 0)) or 0))
            if record is None:
                kept.append(finding)
            else:
                suppressed.append({"finding": finding, "suppression": record})
        return kept, suppressed

    def stats(self) -> dict:
        by_state: dict[str, int] = {}
        for case in self.cases.values():
            by_state[case.state] = by_state.get(case.state, 0) + 1
        return {"cases": len(self.cases), "by_state": by_state,
                "suppressions": len(self.suppressions),
                "host_scoped": sum(1 for s in self.suppressions if s["scope"] == "host")}
