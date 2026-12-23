"""Follow a directory and score each capture that lands in it.

This is continuous operation without a live capture handle: reading a network
interface needs libpcap, and this engine has no dependency outside the standard
library. A directory follower is honest about what it is - it sees capture
files that arrive on disk, whether a scheduled tcpdump wrote them, a sensor
exported them, or a Zeek job rotated them - and the README says exactly what it
does not see.

Three properties matter more than the loop:

* A file still being written is not analysed. A capture copied in over a
  network share is half a file for a moment, and scoring half a file reports a
  clean capture. A file is taken once its size and mtime have been quiet for
  `settle` seconds.
* A restart does not re-open cases. The last analysed size and mtime of every
  file is kept in a state file beside the case store, so starting the watcher
  again picks up where it stopped rather than duplicating the queue.
* A decision on record holds. Each finding is filtered through the case store
  before it becomes a case, so an endpoint marked benign stays out of the queue
  when it shows up in tomorrow's capture.
"""

from __future__ import annotations

import json
import os
import time

from . import analyze as analyzemod
from . import asn as asnmod
from . import pcap as pcapmod
from . import triage

SUFFIXES = (".pcap", ".pcapng", ".cap")


class Watcher:
    def __init__(self, directory: str, *, store_path: str = "cases.json",
                 state_path: str = None, settle: float = 2.0,
                 min_score: float = 50.0, popular: str = None,
                 asn_table: str = None, ja3_blocklist: str = None,
                 sensor: str = None) -> None:
        self.directory = directory
        self.store_path = store_path
        self.state_path = state_path or store_path + ".watch.json"
        self.settle = float(settle)
        self.min_score = float(min_score)
        self.popular = analyzemod.load_popular_domains(popular) if popular else {}
        self.blocklist = analyzemod.load_ja3_blocklist(ja3_blocklist) if ja3_blocklist else {}
        self.asn_lookup = asnmod.load(asn_table) if asn_table else None
        # A decision is recorded against a sensor label, not against a file
        # name. In a followed directory every capture is a new file, so a
        # label taken from the file name would re-queue an endpoint the analyst
        # already cleared every time a new capture landed. The label defaults
        # to the directory being followed: that is the thing that keeps
        # producing captures.
        self.sensor = sensor or os.path.basename(os.path.abspath(directory)) or "watch"
        self.store = triage.Store(store_path)
        self.seen = self._load_state()

    # -- state ---------------------------------------------------------
    def _load_state(self) -> dict:
        try:
            with open(self.state_path) as fh:
                loaded = json.load(fh)
        except (OSError, ValueError):
            return {}
        return loaded if isinstance(loaded, dict) else {}

    def _save_state(self) -> None:
        tmp = self.state_path + ".tmp"
        with open(tmp, "w") as fh:
            json.dump(self.seen, fh, indent=1, sort_keys=True)
        os.replace(tmp, self.state_path)

    def _fingerprint(self, stat) -> list:
        return [int(stat.st_size), int(stat.st_mtime)]

    # -- the directory -------------------------------------------------
    def candidates(self, now: float = None) -> list:
        """Capture files that are new or changed, and have stopped being written."""
        now = time.time() if now is None else now
        found = []
        try:
            names = sorted(os.listdir(self.directory))
        except OSError as exc:
            raise OSError("cannot read %s: %s" % (self.directory, exc))
        for name in names:
            if not name.lower().endswith(SUFFIXES):
                continue
            path = os.path.join(self.directory, name)
            try:
                stat = os.stat(path)
            except OSError:
                continue
            if not os.path.isfile(path):
                continue
            if now - stat.st_mtime < self.settle:
                continue
            if self.seen.get(os.path.abspath(path), [None, None])[:2] == self._fingerprint(stat):
                continue
            found.append((path, stat))
        return found

    # -- one file ------------------------------------------------------
    def process(self, path: str, stat=None) -> dict:
        """Analyse one capture, queue what crossed a line, and remember it ran."""
        key = os.path.abspath(path)
        report = {"file": path, "opened": 0, "held_back": 0, "flagged": 0,
                  "result": None, "error": None}
        try:
            result = analyzemod.analyze_capture(
                path, ja3_blocklist=self.blocklist, popular_domains=self.popular,
                asn_lookup=self.asn_lookup, min_score=self.min_score)
        except (pcapmod.PcapError, OSError) as exc:
            # A capture that cannot be read is reported once and not retried:
            # otherwise a corrupt file in the directory is analysed on every
            # pass, forever, and fills the log with the same error.
            report["error"] = str(exc)
            self._remember(key, stat, report)
            return report
        flagged = analyzemod.flagged_rows(result)
        kept, dropped = self.store_filter(flagged, sensor=self.sensor)
        for finding in kept:
            self.store.open_case({**finding, "sensor": self.sensor,
                                  "source_file": os.path.basename(path)})
        report.update({"result": result, "flagged": len(flagged),
                       "opened": len(kept), "held_back": len(dropped)})
        self._remember(key, stat, report)
        return report

    def store_filter(self, findings: list, sensor: str = "") -> tuple:
        # Re-read the store each pass: the console or a `beaconhunter case`
        # command may have recorded a decision since the last capture landed.
        self.store = triage.Store(self.store_path)
        return self.store.filter(findings, sensor=sensor)

    def _remember(self, key: str, stat, report: dict) -> None:
        if stat is None:
            try:
                stat = os.stat(key)
            except OSError:
                stat = None
        record = (self._fingerprint(stat) if stat is not None else [0, 0])
        record += [report.get("opened", 0), report.get("held_back", 0),
                   time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())]
        if report.get("error"):
            record.append("error: %s" % report["error"])
        self.seen[key] = record
        self._save_state()


def watch(directory: str, *, on_report=None, once: bool = False, interval: float = 2.0,
          **kwargs) -> list:
    """Follow `directory` forever, or one pass with `once=True`.

    Returns every report it produced, so a test or `--once` run can assert on
    what happened without parsing the log.
    """
    watcher = Watcher(directory, **kwargs)
    reports = []
    while True:
        for path, stat in watcher.candidates():
            report = watcher.process(path, stat)
            reports.append(report)
            if on_report is not None:
                on_report(report)
        if once:
            return reports
        time.sleep(interval)
