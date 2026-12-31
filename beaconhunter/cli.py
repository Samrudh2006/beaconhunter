"""Command line interface."""

from __future__ import annotations

import argparse
import ipaddress
import json
import shutil
import os
import re
import sys
import time

from . import ingest, aggregate as aggregatemod
from . import detector as detectormod
from . import __version__
from . import analyze, declared as declaredmod, explain, asn, enrich as enrichmod, evaluate, export as exportmod, ionout, pcap, ticket as ticketmod, triage, watch as watchmod

def data_dir() -> str:
    """Where the intel tables live: this repository's data/, or a user cache.

    An installed wheel has no data/ beside the package - the tables are 11 MB
    and are not shipped - so they have to live somewhere writable and findable
    after `pip install`. The repository path wins when it exists, so the
    published numbers keep being measured with the committed tables.
    """
    repository = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data")
    if os.path.isdir(repository):
        return repository
    return os.path.join(os.path.expanduser("~"), ".cache", "beaconhunter", "data")


DEFAULT_POPULAR = os.path.join(data_dir(), "popular-domains-top1m.csv.gz")
DEFAULT_ASN = os.path.join(data_dir(), "ip2asn-v4.tsv.gz")


def _check_inputs(args) -> list[str]:
    """Problems with the arguments that would otherwise be silently ignored.

    A mistyped --host did not fail: it became the label of a host that is not
    in the capture, so the run scored nothing against it and looked clean. A
    mistyped --popular, --ja3 or --asn path did not fail either: the loader
    returned an empty table and the scoring quietly ran without the popularity
    discount, which changes what the numbers mean. Both are inputs the analyst
    asked for, so both stop the run instead of being dropped.
    """
    problems: list[str] = []
    for value in args.host or []:
        try:
            ipaddress.ip_address(value)
        except ValueError:
            problems.append("--host %s: not an IP address" % value)
    for attr, flag in (("popular", "--popular"), ("ja3", "--ja3"), ("asn", "--asn")):
        path = getattr(args, attr, None)
        if path and not os.path.exists(path):
            problems.append("%s %s: no such file" % (flag, path))
    return problems


def _load_intel(args):
    popular = analyze.load_popular_domains(args.popular) if getattr(args, "popular", None) else {}
    blocklist = analyze.load_ja3_blocklist(args.ja3) if getattr(args, "ja3", None) else {}
    asn_lookup = asn.load(args.asn) if getattr(args, "asn", None) else None
    return popular, blocklist, asn_lookup


def _fmt_span(seconds: float) -> str:
    if seconds is None:
        return "-"
    if seconds < 120:
        return "%.0fs" % seconds
    if seconds < 7200:
        return "%.0fm" % (seconds / 60)
    if seconds < 172800:
        return "%.1fh" % (seconds / 3600)
    return "%.1fd" % (seconds / 86400)


def _count(n) -> str:
    return "{:,}".format(int(n or 0))


# The same reasons the engine records, in the words a terminal reader can act on.
_SKIP_LABELS = {
    "not_tcp_or_udp": "not TCP or UDP",
    "icmp": "ICMP (not scored)",
    "arp": "ARP",
    "llc_snap": "802.3 LLC/SNAP",
    "fragment": "fragment",
    "unreadable_link": "unreadable link layer",
    "truncated_header": "truncated header",
    "malformed_header": "malformed header",
    "not_ipv6": "not IPv6",
    "not_ipv4": "not IPv4",
    "not_ip": "not IP",
}


def _skipped_phrase(coverage: dict) -> str:
    reasons = coverage.get("skipped_by_reason") or {}
    parts = ["%s %s" % (_count(v), _SKIP_LABELS.get(k, k.replace("_", " ")))
             for k, v in sorted(reasons.items(), key=lambda kv: (-kv[1], kv[0]))]
    return "%s of %s frames not scored%s" % (
        _count(coverage.get("frames_skipped")), _count(coverage.get("frames")),
        (" (%s)" % ", ".join(parts)) if parts else "")


def _coverage_sentence(result: dict) -> str:
    """The net behind the ranking, for the terminal.

    The console shows this and the CLI did not, which meant a capture with 72,710
    frames the engine never scored printed one line saying "628761 packets" and
    nothing else: the number read as complete coverage. Same facts, same refusal
    to let an empty ranking pass for a clean capture.
    """
    c = result.get("coverage") or {}
    bits = []
    cand = c.get("candidates_scored")
    if cand is not None:
        bits.append("%s destination%s scored as check-in candidate%s"
                    % (_count(cand), "" if cand == 1 else "s", "" if cand == 1 else "s"))
        if c.get("candidates_discounted"):
            bits.append("%s of them discounted on the destination's own name"
                        % _count(c["candidates_discounted"]))
    if c.get("tcp_flows") and not c.get("tcp_flows_with_handshake"):
        bits.append("no TCP handshake, so no session could be built")
    if c.get("sessions_built"):
        bits.append("%s session%s built" % (_count(c["sessions_built"]),
                                            "" if c["sessions_built"] == 1 else "s"))
    if c.get("quic_unparsed"):
        bits.append("%s UDP flow%s to a QUIC port did not parse"
                    % (_count(c["quic_unparsed"]), "" if c["quic_unparsed"] == 1 else "s"))
    if c.get("frames_skipped"):
        bits.append(_skipped_phrase(c))
    return "; ".join(bits)


def _print_capture(result: dict, min_score: float) -> None:
    # Grouped the same way the coverage line below it is grouped, and the same way
    # the console groups: 628,761 in one line and 628761 in the next reads as two
    # different numbers.
    print("%s  (%s, %s, %s packet%s, %s flows, %s)"
          % (result["file"], _fmt_span(result["duration_s"]),
             "%.1f MB" % (result["size_bytes"] / 1e6), _count(result["packets_total"]),
             "" if result["packets_total"] == 1 else "s",
             _count(result["flows"]), ", ".join(result["monitored_hosts"]) or "no host"))
    if result.get("suppressed"):
        # Otherwise a run with a decision on record looks exactly like a run
        # where the detector found nothing, and the analyst cannot tell a
        # remembered benign from a miss.
        print("  %d finding(s) held back by a case marked benign" % result["suppressed"])
    declared_summary = result.get("declared") or {}
    if declared_summary:
        # The count is printed twice on purpose: an operator who declares their own
        # infrastructure still sees the whole number, and the declared part of it
        # named separately rather than subtracted.
        total_flagged = (result.get("flagged_beacons", 0) + result.get("flagged_sessions", 0)
                         + result.get("flagged_dns", 0))
        declared_flagged = sum(1 for key in ("beacons", "sessions", "dns_tunnels")
                               for row in (result.get(key) or [])
                               if row.get("declared") and row.get("score", 0) >= 50)
        print("  %d finding(s) flagged, %d of them on infrastructure you declared%s"
              % (total_flagged, declared_flagged,
                 (" (%s)" % declared_summary.get("source")) if declared_summary.get("source") else ""))
    beacons = [b for b in result["beacons"] if b["score"] >= min_score]
    sessions = [s for s in result.get("sessions", []) if s["score"] >= 50]
    tunnels = [t for t in result.get("dns_tunnels", []) if t["score"] >= 50]
    coverage = result.get("coverage") or {}
    sentence = _coverage_sentence(result)
    if sentence:
        print("  coverage: %s" % sentence)
    if not (beacons or sessions or tunnels):
        # An empty ranking is an answer only if the reader can see the net that
        # produced it. One line saying what was scored, then the sentence that
        # refuses the other reading, so a quiet capture never looks like a clean one.
        print("  no finding above the threshold; nothing here says this capture is clean,"
              " it says what the tool could see")
    if beacons:
        cand = coverage.get("candidates_scored")
        if cand:
            print("  beacons (%d of %d candidate destination%s at or above %.1f)"
                  % (len(beacons), cand, "" if cand == 1 else "s", min_score))
        else:
            print("  beacons")
        print("  %5s  %-15s %-15s %5s %-9s %6s %8s %7s %-6s %s"
              % ("score", "client", "server", "port", "method", "events", "interval", "jitter", "tier", "context"))
        for b in beacons:
            ctx = b.get("sni") or (b.get("org") or "")
            print("  %5.1f  %-15s %-15s %5d %-9s %6d %8.1f %6.1f%% %-6s %s"
                  % (b["score"], b["client"], b["server"], b["server_port"], b["method"],
                     b["events"], b["interval_median"], b["jitter_pct"], b["tier"], ctx[:38]))
    _declared_notes(beacons, "beacon")
    if sessions:
        print("  sustained sessions")
        for s in sessions[:6]:
            print("  %5.1f  %-15s %-15s %5d  %9s pkts  %8s  %s"
                  % (s["score"], s["client"], s["server"], s["server_port"], _count(s["packets"]),
                     _fmt_span(s["duration_s"]), "; ".join(s["reasons"][:2])[:60]))
    _declared_notes(sessions, "session")
    if tunnels:
        print("  DNS tunnels")
        for t in tunnels[:5]:
            print("  %5.1f  %-15s %-30s %8s queries  %8s unique  %.1f%% TXT"
                  % (t["score"], t["client"], t["domain"], _count(t["queries"]), _count(t["unique_names"]),
                     100 * t["txt_share"]))
    _declared_notes(tunnels, "dns tunnel")
    quic = result.get("quic") or {}
    if quic.get("flows"):
        versions = ", ".join(quic.get("versions") or []) or "unknown version"
        print("  QUIC  %d flows (%d initial), %s - headers parsed, handshake encrypted,"
              " scored on timing" % (quic["flows"], quic.get("initial", 0), versions))
    elif quic.get("unparsed_udp"):
        print("  QUIC  %d UDP flows to a QUIC port did not parse as QUIC; their payload was"
              " not scored" % quic["unparsed_udp"])
    if result.get("ja3s"):
        print("  server fingerprints (JA3S): %d distinct" % len(result["ja3s"]))
    print()


def _declared_notes(rows, kind):
    """The operator's declaration, said beside the findings it covers.

    The two-count line above says how many findings sit on declared infrastructure; this
    says which ones, in the row's own terms, so a reader can check the claim against the
    table rather than take the count on trust. Nothing is removed and no score moves -
    the note is printed after the ranking, not in place of it.
    """
    declared = [row for row in rows or [] if row.get("declared")]
    if not declared:
        return
    print("  declared, annotated and not suppressed (%s):" % kind)
    for row in declared:
        note = row["declared"]
        where = "%s -> %s" % (row.get("client") or row.get("host") or "?",
                              row.get("server") or row.get("domain") or "?")
        print("    %s  declared by the operator on %s, from %s - annotated, not suppressed"
              % (where, note.get("declared_on") or "an unrecorded date",
                 note.get("source") or "a declarations file"))


DEMO_NOTE = (
    "This is the demo: one bundled capture, the real engine, and nothing to fetch. "
    "Point `beaconhunter analyze` at your own pcap when you have one."
)


def demo_sample() -> str:
    """The bundled capture, whether this is a wheel, an sdist or a checkout."""
    try:
        from importlib.resources import files
        return str(files("beaconhunter").joinpath("demo", "sample-beacon.pcap"))
    except (ImportError, FileNotFoundError):  # pragma: no cover - very old Python
        return os.path.join(os.path.dirname(os.path.abspath(__file__)), "demo",
                            "sample-beacon.pcap")


def cmd_demo(args) -> int:
    """Score the bundled capture and print the paragraph that explains it."""
    sample = demo_sample()
    if not os.path.exists(sample):
        print("the demo capture is missing from this installation (%s)" % sample,
              file=sys.stderr)
        return 2
    print(DEMO_NOTE)
    print("capture: %s" % sample)
    print()
    import tempfile
    handle, payload_path = tempfile.mkstemp(suffix=".json")
    os.close(handle)
    analyze_args = argparse.Namespace(
        pcaps=[sample], json=payload_path, markdown="", min_score=55.0,
        host=None, include_internal=False,
        popular=DEFAULT_POPULAR if os.path.exists(DEFAULT_POPULAR) else None,
        ja3=None, asn=DEFAULT_ASN if os.path.exists(DEFAULT_ASN) else None,
        suppress=None, enrich=False, baseline=False, verbose=False, quiet_json=True)
    code = cmd_analyze(analyze_args)
    if code != 0:
        return code
    print()
    try:
        with open(payload_path, encoding="utf-8") as fh:
            payload = json.load(fh)
        # The explanation is printed here rather than described: a demo that ends
        # by telling someone which command to run has shown them a table, not what
        # the tool is for.
        from . import explain as explain_mod
        print(explain_mod.explain_analysis(payload))
    finally:
        if args.json:
            shutil.copyfile(payload_path, args.json)
            print("\nwrote %s" % args.json)
        os.unlink(payload_path)
    return 0


def cmd_analyze(args) -> int:
    problems = _check_inputs(args)
    if problems:
        for problem in problems:
            print("beaconhunter: %s" % problem, file=sys.stderr)
        return 2
    popular, blocklist, asn_lookup = _load_intel(args)
    if not popular and not getattr(args, "popular", None):
        # An installed wheel has no intel tables, and a score computed without
        # the popularity discount is not the score the README publishes. Say so
        # rather than letting a quieter number pass for the measured one.
        print("beaconhunter: no popularity table at %s, so these scores are computed without "
              "the SNI and telemetry discount; `beaconhunter fetch-intel` downloads it"
              % DEFAULT_POPULAR, file=sys.stderr)
    declared = declaredmod.load(getattr(args, "declared", None))
    results = []
    unreadable = 0
    for path in args.pcaps:
        try:
            result = analyze.analyze_capture(
                path,
                ja3_blocklist=blocklist,
                popular_domains=popular,
                asn_lookup=asn_lookup,
                min_score=args.min_score,
                monitored_hosts=args.host or None,
                include_internal=args.include_internal,
                baseline=args.baseline,
                enrich=args.enrich,
                declared=declared,
            )
        except pcap.PcapError as exc:
            print("beaconhunter: %s: %s" % (path, exc), file=sys.stderr)
            unreadable += 1
            continue
        except OSError as exc:
            print("beaconhunter: %s: %s" % (path, exc), file=sys.stderr)
            unreadable += 1
            continue
        if getattr(args, "suppress", None):
            store = triage.Store(args.suppress)
            held = 0
            for key in ("beacons", "sessions", "dns_tunnels"):
                rows = result.get(key) or []
                kept, dropped = store.filter(rows, sensor=result.get("file", ""))
                result[key] = kept
                held += len(dropped)
            block = result.get("baseline") or {}
            if block.get("findings"):
                kept, dropped = store.filter(block["findings"], sensor=result.get("file", ""))
                block["findings"] = kept
                block["flagged"] = sum(1 for f in kept if f["score"] >= f["threshold"])
                held += len(dropped)
            block = result.get("anomaly") or {}
            if block.get("findings"):
                kept, dropped = store.filter(block["findings"], sensor=result.get("file", ""))
                block["findings"] = kept
                block["flagged"] = sum(1 for f in kept if f["score"] >= f["threshold"])
                held += len(dropped)
            result["suppressed"] = held
        for warning in result.get("capture_warnings", []):
            print("beaconhunter: %s: %s" % (result["file"], warning), file=sys.stderr)
        results.append(result)
        if not args.json:
            _print_capture(result, args.min_score)
        elif args.verbose:
            print("analysed %s: %d beacons, %d sessions, %d dns" %
                  (result["file"], result["flagged_beacons"], result["flagged_sessions"], result["flagged_dns"]),
                  file=sys.stderr)
    payload = results[0] if len(results) == 1 else {"captures": results}
    if args.json:
        text = json.dumps(payload, indent=1)
        if args.json == "-":
            print(text)
        else:
            with open(args.json, "w") as fh:
                fh.write(text)
            # `demo` writes its scratch payload here; naming a temp file the reader
            # never asked for is noise on the one command meant to be noise-free.
            if not getattr(args, "quiet_json", False):
                print("wrote %s" % args.json, file=sys.stderr)
    if args.markdown:
        with open(args.markdown, "w") as fh:
            fh.write(render_markdown(results))
        print("wrote %s" % args.markdown, file=sys.stderr)
    if getattr(args, "ion", None):
        if not ionout.available():
            print(ionout.MISSING, file=sys.stderr)
            return 2
        written = ionout.write(payload, args.ion)
        print("wrote %s (%d bytes of Ion)" % (args.ion, written), file=sys.stderr)
    post_url = getattr(args, "post", "") or ""
    if post_url and results:
        # Off unless asked. One capture is one alert, so a run over three captures posts
        # three alerts, each with its own id, and a refusal stops the run with its reason.
        try:
            revision = ingest.engine_revision(getattr(args, "post_revision", ""))
        except ValueError as exc:
            print("beaconhunter: %s" % exc, file=sys.stderr)
            return 2
        # A result names its capture by file name, so the path it was read from is looked
        # up here: the alert id has to be a hash of the bytes that were scored.
        by_name = {}
        for candidate in args.pcaps:
            by_name.setdefault(os.path.basename(candidate), candidate)
        for result in results:
            name = result.get("file") or ""
            path = by_name.get(name, name)
            try:
                alert_id = getattr(args, "post_alert_id", "") or ingest.capture_alert_id(path)
            except OSError as exc:
                print("beaconhunter: %s" % exc, file=sys.stderr)
                return 2
            code = ingest.deliver(post_url, result, alert_id=alert_id, revision=revision,
                                  title=("BeaconHunter: %s" % os.path.basename(name or path))[:200],
                                  token_var=getattr(args, "post_token_env", ingest.TOKEN_VAR))
            if code:
                return code
    if unreadable and unreadable == len(args.pcaps):
        return 2
    if results and not any(r["packets_parsed"] for r in results):
        print("beaconhunter: nothing could be analysed in %d capture(s)" % len(results),
              file=sys.stderr)
        return 3
    return 0


def render_markdown(results: list[dict]) -> str:
    lines = ["# BeaconHunter report", ""]
    for r in results:
        lines.append("## %s" % r["file"])
        lines.append("")
        line = ("- packets: %d (%d parsed), flows: %d, duration: %s"
                % (r["packets_total"], r["packets_parsed"], r["flows"], _fmt_span(r["duration_s"])))
        coverage = r.get("coverage") or {}
        if coverage.get("frames_skipped"):
            line += "; " + _skipped_phrase(coverage)
        lines.append(line)
        lines.append("- sha256: `%s`" % r["sha256"])
        lines.append("")
        beacons = [b for b in r["beacons"] if b["score"] >= 55]
        if beacons:
            lines.append("| score | client | server | port | interval | jitter | events | method | context |")
            lines.append("|---:|---|---|---:|---:|---:|---:|---|---|")
            for b in beacons:
                lines.append("| %.1f | %s | %s | %d | %.1fs | %.1f%% | %d | %s | %s |"
                             % (b["score"], b["client"], b["server"], b["server_port"],
                                b["interval_median"], b["jitter_pct"], b["events"], b["method"],
                                (b.get("sni") or b.get("org") or "")))
            lines.append("")
        tunnels = [t for t in r.get("dns_tunnels", []) if t["score"] >= 50]
        for t in tunnels:
            lines.append("- DNS tunnel candidate **%s** from %s: %d queries, %d unique names, score %.1f"
                         % (t["domain"], t["client"], t["queries"], t["unique_names"], t["score"]))
        if not (beacons or tunnels):
            lines.append("- no finding above the threshold; nothing here says this capture is clean,"
                         " it says what the tool could see")
    return "\n".join(lines) + "\n"


def cmd_eval(args) -> int:
    # --no-intel is the explicit way to score without the tables: it drops
    # them, it does not merely stop insisting on them.
    out = evaluate.run(args.manifest, args.captures, args.out,
                       popular_path=None if args.no_intel else args.popular,
                       ja3_path=args.ja3,
                       asn_path=None if args.no_intel else args.asn,
                       require_intel=not args.no_intel)
    # The address of the number: which engine bytes and which commit produced it. Without
    # this a published precision describes whatever code happened to be in the tree that day.
    from . import provenance
    out["provenance"] = provenance.describe()
    with open(os.path.join(args.out, "eval.json"), "w") as fh:
        json.dump(out, fh, indent=1)
    intel = out["intel"]
    for name in ("popular", "asn", "ja3"):
        row = intel.get(name)
        if not row:
            print("intel %-8s none" % name)
        elif name == "popular":
            print("intel %-8s %s (%d domains, sha256 %s)" % (name, row["path"], row["domains"], row["sha256"][:12]))
        elif name == "asn":
            print("intel %-8s %s (%s ranges, sha256 %s)" % (name, row["path"], row["ranges"], row["sha256"][:12]))
        else:
            print("intel %-8s %s (%d fingerprints, sha256 %s)" % (name, row["path"], row["fingerprints"], row["sha256"][:12]))
    print("%-10s %4s %4s %4s %9s %8s %8s" % ("threshold", "TP", "FP", "FN", "precision", "recall", "captures"))
    for row in out["thresholds"]:
        print("%-10d %4d %4d %4d %9.3f %8.3f %4d/%-3d"
              % (row["threshold"], row["tp"], row["fp"], row["fn"], row["precision"],
                 row["recall"], row["captures_detected"], row["malware_captures"]))
    s = out["sessions"]
    print("\nsessions (threshold 50): precision %.3f recall %.3f, %d/%d captures"
          % (s["precision"], s["recall"], s["captures_detected"], s["malware_captures"]))
    c = out["combined"]
    print("combined: precision %.3f recall %.3f, %d/%d captures, %d endpoints"
          % (c["precision"], c["recall"], c["captures_detected"], c["malware_captures"], len(c["endpoints"])))
    d = out["dns"]
    print("dns tunnels: %d/%d captures, benign false positives %d" % (d["detected"], d["captures"], d["benign_false_positives"]))
    print("wrote %s" % os.path.join(args.out, "eval.json"))
    return 0


def _print_live_findings(engine, seen: list) -> None:
    from .live import Finding  # noqa: F401  (type only)

    for finding in engine.findings[seen[0]:]:
        print("  %5.1f  %-15s %-15s %5d  %-10s %4d events  %6.1fs  line %.1f  %s"
              % (finding.score, finding.client, finding.server, finding.port,
                 finding.method, finding.events, finding.interval_median,
                 finding.threshold, "; ".join(finding.reasons[:2])[:70]))
    seen[0] = len(engine.findings)


def cmd_live(args) -> int:
    """Score a stream instead of a file: an interface, a conn.log, or a replay."""
    from . import live

    popular, blocklist, asn_lookup = _load_intel(args)
    store = triage.Store(args.suppress) if getattr(args, "suppress", None) else None
    engine = live.LiveEngine(sensor=args.sensor, asn_lookup=asn_lookup,
                             idle_timeout=args.idle_timeout, min_score=args.min_score,
                             monitored=args.monitored, store=store)
    seen = [0]
    started = time.time()
    if args.iface:
        source = live.InterfaceSource(args.iface)
        print("listening on %s as sensor %s (idle timeout %.0fs)"
              % (args.iface, args.sensor, args.idle_timeout))
        try:
            for packet in source.packets(duration=args.duration):
                engine.feed_packet(packet)
                if len(engine.findings) > seen[0]:
                    _print_live_findings(engine, seen)
        finally:
            source.close()
    elif args.zeek:
        print("reading %s as sensor %s%s"
              % (args.zeek, args.sensor, " (following)" if args.follow else ""))
        live.run_zeek(args.zeek, engine, follow=args.follow,
                      on_finding=lambda eng: _print_live_findings(eng, seen))
    elif args.replay:
        for path in args.replay:
            print("replaying %s as sensor %s" % (path, args.sensor))
            live.replay_pcap(path, engine,
                             on_finding=lambda eng: _print_live_findings(eng, seen))
    else:
        print("beaconhunter live: give --iface, --zeek or --replay", file=sys.stderr)
        return 2
    stats = engine.stats()
    stats["elapsed_s"] = round(time.time() - started, 2)
    if args.json:
        payload = {"stats": stats, "findings": [f.to_dict() for f in engine.findings]}
        text = json.dumps(payload, indent=1)
        if args.json == "-":
            print(text)
        else:
            with open(args.json, "w") as fh:
                fh.write(text)
            print("wrote %s" % args.json, file=sys.stderr)
    print("%d connections, %d packets, %d findings, %d hosts (%d with a learned line),"
          " %.1fs"
          % (stats["connections"], stats["packets"], stats["findings"], stats["hosts"],
             stats["warm_hosts"], stats["elapsed_s"]))
    return 0


def cmd_detector(args) -> int:
    if args.action == "example":
        print(json.dumps(detectormod.EXAMPLE, indent=1))
        return 0
    if args.action == "validate":
        spec = json.load(open(args.spec))
        problems = detectormod.validate(spec)
        for problem in problems:
            print(problem, file=sys.stderr)
        print("%s: %s" % (args.spec, "valid" if not problems else "invalid"))
        return 0 if not problems else 1
    if args.action == "run":
        spec = detectormod.load(args.spec)
        with open(args.json_path) as fh:
            payload = json.load(fh)
        results = payload.get("captures") or [payload]
        total = 0
        for result in results:
            out = detectormod.run(spec, detectormod.rows_from_result(result))
            total += out["matches"]
            if out["matches"]:
                print("%-40s %d match(es)" % (result.get("file", "capture"), out["matches"]))
                for hit in out["hits"][:5]:
                    print("   %5.1f  %-15s %-15s %5d  %s"
                          % (hit.get("score", 0.0), hit.get("client", ""), hit.get("server", ""),
                             hit.get("server_port", 0), hit.get("method", "")))
        print("%d match(es) across %d capture(s)" % (total, len(results)))
        return 0
    if args.action == "install":
        spec = detectormod.load(args.spec)
        written = detectormod.install(spec, directory=args.directory)
        print("wrote %s" % written["path"])
        print("commit it with:")
        print("  %s" % written["command"])
        return 0
    print("beaconhunter detector: choose example, validate, run or install", file=sys.stderr)
    return 2


def cmd_aggregate(args) -> int:
    blocks = []
    for path in args.results:
        with open(path) as fh:
            payload = json.load(fh)
        if "captures" in payload:
            for capture in payload["captures"]:
                blocks.append({"sensor": capture.get("id", path), "findings": capture.get("beacons", [])})
            continue
        findings = payload.get("findings") or payload.get("beacons") or []
        blocks.append({"sensor": payload.get("sensor") or payload.get("file") or path,
                       "findings": findings})
    merged = aggregatemod.merge(blocks)
    with open(args.out, "w") as fh:
        json.dump(merged, fh, indent=1)
    print("%d sensor(s), %d findings in, %d endpoints out, %d corroborated by more than one sensor"
          % (merged["sensor_count"], merged["findings_in"], merged["endpoints_out"],
             merged["corroborated"]))
    print("wrote %s" % args.out)
    return 0


def cmd_ticket(args) -> int:
    with open(args.json_path) as fh:
        payload = json.load(fh)
    rows = list(payload.get("findings") or [])
    if not rows:
        # What crossed a published line, with the line it crossed: a ticket for
        # a session judged at 50 was printing "line 55.0" and calling itself a
        # beacon, because this read the two candidate lists and hard-coded the
        # beacon threshold for both.
        rows = analyze.flagged_rows(payload)
    if not rows:
        rows = detectormod.rows_from_result(payload)
    if not rows:
        print("beaconhunter ticket: no findings in %s" % args.json_path, file=sys.stderr)
        return 2
    # The ticket is for the strongest finding unless a specific one is asked
    # for: a list sorted by score starts at the top, and a list of low-scoring
    # candidates does not. Candidates below the published line are kept in the
    # analysis file as ranking evidence, and are only used here when nothing
    # crossed the line.
    ordered = sorted(rows, key=lambda r: float(r.get("score", 0.0)), reverse=True)
    finding = ordered[args.finding_index] if args.finding_index < len(ordered) else ordered[0]
    threshold = float(finding.get("threshold") or 55.0)
    below_line = float(finding.get("score", 0.0)) < threshold
    finding = {**finding, "threshold": threshold, "below_line": below_line}
    context = (payload.get("address_context") or {})
    names = context.get("names") or {}
    first_seen = context.get("first_seen") or {}
    context = {"names": names.get(finding.get("server"), []),
               "first_seen": first_seen.get(finding.get("server")),
               "sources": {"names": "SNI and DNS answers observed on this sensor" if names else "",
                           "first_seen": "earliest sighting in this capture" if first_seen else "",
                           "asn": "", "reputation": ""}}
    if args.enriched and os.path.exists(args.enriched):
        with open(args.enriched) as fh:
            enriched = json.load(fh)
        for row in enriched.get("findings", []):
            if row.get("server") == finding.get("server"):
                context = row.get("context") or context
                break
    ticket = ticketmod.ticket_from_finding(finding, analyst=args.analyst,
                                           state=args.state, context=context)
    written = ticketmod.write_ticket(ticket, args.out, fmt=args.format)
    print("wrote %s" % ", ".join(written))
    if getattr(args, "webhook", None):
        # The same object that was just written, sent to the queue. A failed post is a failed
        # run: a ticket that reached the disk and not the case system is a case nobody works.
        posted = ticketmod.post_webhook(ticketmod.ticket_bytes(ticket, args.out + ".json"),
                                       args.webhook)
        print("posted %d bytes to %s: HTTP %s" % (posted["bytes"], posted["url"], posted["status"]))
        if not posted["ok"]:
            print("beaconhunter ticket: the webhook refused it%s"
                  % ((" - " + posted["error"]) if posted.get("error") else ""), file=sys.stderr)
            return 1
    return 0


def cmd_enrich(args) -> int:
    with open(args.json_path) as fh:
        payload = json.load(fh)
    rows = payload.get("findings") or payload.get("beacons") or []
    context = payload.get("address_context") or {}
    blocklist = enrichmod.load_blocklist(args.blocklist)
    out = enrichmod.enrich_findings(rows, asn_lookup=asn.load(args.asn) if args.asn else None,
                                    names=context.get("names"),
                                    first_seen=context.get("first_seen"),
                                    blocklist=blocklist)
    with open(args.out, "w") as fh:
        json.dump(out, fh, indent=1)
    print("%d finding(s) enriched: %d with an ASN, %d with a name, %d with a first sighting, "
          "%d with a reputation hit"
          % (out["count"], out["filled"]["asn"], out["filled"]["names"],
             out["filled"]["first_seen"], out["filled"]["reputation"]))
    print("wrote %s" % args.out)
    return 0


def cmd_explain(args: argparse.Namespace) -> int:
    """Explain the findings in an analysis file, from the numbers behind them."""
    with open(args.json_path) as fh:
        payload = json.load(fh)
    captures = payload.get("captures") or [payload]
    printed = 0
    for capture in captures:
        text = explain.explain_analysis(capture, limit=args.limit or None)
        if len(captures) > 1:
            print("== %s" % (capture.get("file") or capture.get("path") or "capture"))
        print(text)
        printed += 1
    return 0


def cmd_export(args) -> int:
    with open(args.json_path) as fh:
        payload = json.load(fh)
    # What crossed a published line, not the whole candidate list: exporting
    # every candidate wrote a rule per connection above the ranking floor, so a
    # capture with one finding produced twenty rules and the one that mattered
    # was not the file a reader opened first. --all keeps the old behaviour for
    # anyone who wants to sweep the candidates.
    rows = payload.get("findings") or (
        detectormod.rows_from_result(payload) if args.all else analyze.flagged_rows(payload))
    skipped = 0 if payload.get("findings") or args.all else analyze.candidate_rows(payload) - len(rows)
    if not rows:
        print("beaconhunter export: nothing in %s crossed a published line; --all exports the candidates"
              % args.json_path, file=sys.stderr)
        return 2
    results = [exportmod.export(finding) for finding in rows]
    bad = [r for r in results if r["sigma_problems"] or r["stix_problems"]]
    if args.format in ("sigma", "both"):
        os.makedirs(args.out, exist_ok=True)
        for row in results:
            name = re.sub(r"[^A-Za-z0-9_.-]", "_", row["finding_id"])
            with open(os.path.join(args.out, "%s.yml" % name), "w") as fh:
                fh.write(row["sigma"])
    if args.format in ("stix", "both"):
        bundle = {"type": "bundle", "id": "bundle--%s" % __import__("uuid").uuid5(
            exportmod.STIX_NAMESPACE, "batch|%d" % len(results)),
            "objects": [row["stix"]["objects"][0] for row in results]}
        target = args.out if args.format == "stix" else os.path.join(args.out, "stix.json")
        with open(target, "w") as fh:
            json.dump(bundle, fh, indent=1)
    print("exported %d finding(s) that crossed a published line, %d with validation problems"
          % (len(results), len(bad)))
    if skipped:
        print("  %d candidate(s) below the line were not exported; --all exports them" % skipped)
    for row in bad:
        for problem in row["sigma_problems"] + row["stix_problems"]:
            print("  %s: %s" % (row["finding_id"], problem), file=sys.stderr)
    return 1 if bad else 0


def cmd_case(args) -> int:
    store = triage.Store(args.store)
    if args.action == "list":
        cases = [c for c in store.cases.values() if not args.state or c.state == args.state]
        if args.json:
            print(json.dumps([c.to_dict() for c in cases], indent=1))
        else:
            print("%-28s %-9s %5s  %-15s %-15s %5s  %s"
                  % ("case", "state", "score", "client", "server", "port", "reason"))
            for case in sorted(cases, key=lambda c: c.created):
                print("%-28s %-9s %5.1f  %-15s %-15s %5d  %s"
                      % (case.id[:28], case.state, case.score, case.client, case.server,
                         case.port, case.reason[:40]))
        stats = store.stats()
        print("%d cases, %d suppressions (%d host-scoped)"
              % (stats["cases"], stats["suppressions"], stats["host_scoped"]), file=sys.stderr)
        return 0
    if args.action == "import":
        with open(args.json_path) as fh:
            payload = json.load(fh)
        # A queue holds what crossed a line. Importing the candidate list opened
        # nineteen cases for a capture whose finding was the twentieth, and the
        # one the analyst needed was not among them, because it was a session
        # and this read only the beacon list.
        rows = payload.get("findings") or analyze.flagged_rows(payload)
        candidates = (len(rows) if payload.get("findings")
                      else analyze.candidate_rows(payload))
        sensor = payload.get("sensor") or payload.get("file") or "local"
        opened = 0
        for finding in rows:
            if "score" not in finding:
                continue
            store.open_case({**finding, "sensor": sensor}, by=args.by, reason=args.reason)
            opened += 1
        store.save()
        print("opened %d case(s) in %s" % (opened, args.store))
        if candidates > opened:
            print("  %d candidate(s) stayed below the published line and were not opened"
                  % (candidates - opened))
        return 0
    if args.action == "mark":
        if not args.id:
            print("beaconhunter case: mark needs --id", file=sys.stderr)
            return 2
        try:
            case_id = store.resolve(args.id)
            case = store.set_state(case_id, args.state, by=args.by, reason=args.reason,
                                   scope=args.scope)
        except (KeyError, ValueError) as exc:
            print("beaconhunter case: %s" % (exc.args[0] if exc.args else exc), file=sys.stderr)
            return 2
        print("%s -> %s  %s:%d%s"
              % (case.client, case.state, case.server, case.port,
                 "  (suppressed)" if case.state == "benign" else ""))
        return 0
    if args.action == "suppressions":
        if args.json:
            print(json.dumps(store.suppressions, indent=1))
        else:
            for record in store.suppressions:
                print("%-9s %-15s %-15s %5d  %-8s %s"
                      % (record["sensor"][:9], record["client"], record["server"],
                         record["port"], record["scope"], record["reason"][:40]))
        return 0
    print("beaconhunter case: choose list, import, mark or suppressions", file=sys.stderr)
    return 2


def cmd_watch(args) -> int:
    if not os.path.isdir(args.directory):
        print("beaconhunter watch: %s is not a directory" % args.directory, file=sys.stderr)
        return 2
    # A watcher writes to a pipe or a container log; without this the first
    # report sits in a 8 KB buffer and `docker logs` shows nothing for minutes.
    try:
        sys.stdout.reconfigure(line_buffering=True)
    except (AttributeError, ValueError):
        pass
    popular = args.popular if args.popular and os.path.exists(args.popular) else None
    asn_table = args.asn if args.asn and os.path.exists(args.asn) else None

    def report(rep) -> None:
        if rep["error"]:
            print("beaconhunter: %s: %s" % (rep["file"], rep["error"]), file=sys.stderr)
            return
        _print_capture(rep["result"], args.min_score)
        print("  %d finding(s) queued as case(s), %d held back by a decision on record"
              % (rep["opened"], rep["held_back"]))

    print("following %s, %s -> %s"
          % (args.directory, "one pass" if args.once else "every %gs" % args.interval, args.cases),
          file=sys.stderr)
    reports = watchmod.watch(args.directory, on_report=report, once=args.once,
                             interval=args.interval, store_path=args.cases,
                             settle=args.settle, min_score=args.min_score,
                             popular=popular, asn_table=asn_table, ja3_blocklist=args.ja3,
                             sensor=args.sensor)
    if args.json:
        summary = [{k: v for k, v in rep.items() if k != "result"} for rep in reports]
        text = json.dumps(summary, indent=1)
        if args.json == "-":
            print(text)
        else:
            with open(args.json, "w") as fh:
                fh.write(text)
            print("wrote %s" % args.json, file=sys.stderr)
    print("%d capture(s) analysed, %d case(s) opened"
          % (len([r for r in reports if not r["error"]]),
             sum(r["opened"] for r in reports)), file=sys.stderr)
    return 0


def cmd_serve(args) -> int:
    from .web.server import serve
    serve(args.results, port=args.port, host=args.bind, intel=args,
          cases_path=getattr(args, "cases", "cases.json"))
    return 0


def cmd_fetch_intel(args) -> int:
    from . import fetch
    fetch.intel(args.dest)
    return 0


def cmd_fetch_captures(args) -> int:
    from . import fetch
    fetch.captures(args.manifest, args.dest, only=args.only)
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="beaconhunter", description="C2 beacon, session, DNS tunnel and TLS fingerprint detector for real pcaps")
    p.add_argument("--version", action="version", version="beaconhunter %s" % __version__)
    sub = p.add_subparsers(dest="command", required=True)

    d = sub.add_parser("demo", help="score the bundled capture, no arguments needed")
    d.add_argument("--json", nargs="?", const="demo-finding.json", default="",
                   help="also write the analysis here")
    d.set_defaults(func=cmd_demo)

    a = sub.add_parser("analyze", help="score one or more capture files")
    a.add_argument("pcaps", nargs="+")
    a.add_argument("--json", nargs="?", const="-", help="write JSON to this path, or '-' for stdout")
    a.add_argument("--markdown", help="write a markdown report")
    a.add_argument("--ion", metavar="PATH",
                   help="also write the analysis as Amazon Ion (needs beaconhunter[ion])")
    a.add_argument("--min-score", type=float, default=55.0)
    a.add_argument("--host", action="append", help="monitored host IP (repeatable); default: auto-detect")
    a.add_argument("--include-internal", action="store_true", help="also score LAN/multicast destinations")
    a.add_argument("--popular", default=DEFAULT_POPULAR if os.path.exists(DEFAULT_POPULAR) else None)
    a.add_argument("--ja3", help="JA3 blocklist CSV (abuse.ch format)")
    a.add_argument("--asn", default=DEFAULT_ASN if os.path.exists(DEFAULT_ASN) else None,
                   help="ip2asn TSV table (optionally .gz)")
    a.add_argument("--suppress", help="cases.json from `beaconhunter case`; suppressed findings are held back")
    a.add_argument("--declared", metavar="PATH",
                   help="JSON list of your own known-benign hosts and destinations; matches are "
                        "annotated in the output and nothing is removed or re-scored")
    a.add_argument("--post", default="", metavar="URL",
                   help="post each finished capture to a case queue at this URL (off by default)")
    a.add_argument("--post-token-env", default=ingest.TOKEN_VAR, metavar="VAR",
                   help="environment variable holding the workspace token (default %(default)s)")
    a.add_argument("--post-revision", default="", metavar="SHA",
                   help="40-hex commit of the engine that scored this capture; defaults to "
                        "%s or the engine's own identity" % ingest.REVISION_VAR)
    a.add_argument("--enrich", action="store_true",
                   help="also collect the SNI and DNS names observed for each address")
    a.add_argument("--baseline", action="store_true",
                   help="also rank each destination against its own host's history")
    a.add_argument("--verbose", action="store_true")
    a.set_defaults(func=cmd_analyze)

    lv = sub.add_parser("live", help="score a stream: a live interface, a Zeek conn.log, or a pcap replay")
    lv.add_argument("--iface", help="capture from this interface (Linux AF_PACKET, root or CAP_NET_RAW)")
    lv.add_argument("--zeek", help="read a Zeek conn.log (TSV or JSON lines)")
    lv.add_argument("--follow", action="store_true", help="keep reading the conn.log as it is written")
    lv.add_argument("--replay", nargs="+", help="feed capture file(s) through the streaming path")
    lv.add_argument("--sensor", default="local", help="sensor id recorded on every finding")
    lv.add_argument("--duration", type=float, help="stop an interface capture after this many seconds")
    lv.add_argument("--idle-timeout", type=float, default=120.0,
                    help="close a connection after this many seconds of silence (default 120)")
    lv.add_argument("--min-score", type=float, default=0.0)
    lv.add_argument("--suppress", help="cases.json; suppressed findings are counted, not emitted")
    lv.add_argument("--monitored", action="append",
                    help="network being defended, CIDR (repeatable); only hosts inside are tracked")
    lv.add_argument("--json", nargs="?", const="-", help="write findings and stats to this path, or '-'")
    lv.add_argument("--popular", default=DEFAULT_POPULAR if os.path.exists(DEFAULT_POPULAR) else None)
    lv.add_argument("--ja3")
    lv.add_argument("--asn", default=DEFAULT_ASN if os.path.exists(DEFAULT_ASN) else None,
                    help="ip2asn TSV table (optionally .gz)")
    lv.set_defaults(func=cmd_live)

    e = sub.add_parser("eval", help="run the labelled corpus evaluation")
    e.add_argument("--manifest", default="data/manifest.json")
    e.add_argument("--captures", default="captures")
    e.add_argument("--out", default="results")
    e.add_argument("--popular", default=DEFAULT_POPULAR,
                   help="Tranco-style popularity CSV (default: the committed top-100k list)")
    e.add_argument("--ja3")
    e.add_argument("--asn", default=DEFAULT_ASN,
                   help="ip2asn TSV table (default: the committed table)")
    e.add_argument("--no-intel", action="store_true",
                   help="score without the popularity and ASN tables; not comparable with the published numbers")
    e.set_defaults(func=cmd_eval)

    dt = sub.add_parser("detector", help="write, validate, run and install a detector spec")
    dt.add_argument("action", choices=["example", "validate", "run", "install"])
    dt.add_argument("--spec", help="detector JSON file")
    dt.add_argument("--json-path", help="analysis JSON to run the spec over")
    dt.add_argument("--directory", default="detectors", help="where `install` writes the spec")
    dt.set_defaults(func=cmd_detector)

    ag = sub.add_parser("aggregate", help="merge findings from several sensors into one ranked view")
    ag.add_argument("--results", nargs="+", required=True, help="analysis JSON files, one per sensor")
    ag.add_argument("--out", default="merged.json")
    ag.set_defaults(func=cmd_aggregate)

    tk = sub.add_parser("ticket", help="write a case ticket as JSON and/or a one-page PDF")
    tk.add_argument("--json-path", required=True, help="analysis JSON holding the findings")
    tk.add_argument("--finding-index", type=int, default=0)
    tk.add_argument("--enriched", help="enriched.json from `beaconhunter enrich`, for the context")
    tk.add_argument("--state", default="new")
    tk.add_argument("--analyst", default="")
    tk.add_argument("--format", default="both", choices=["json", "pdf", "both"])
    tk.add_argument("--out", default="ticket", help="path stem; .json and .pdf are added")
    tk.add_argument("--webhook", default="",
                    help="POST the ticket JSON to this URL as well (one attempt, no retry; the "
                         "body carries a stable case_id, so a re-run after a failure can be "
                         "deduped by the receiver)")
    tk.set_defaults(func=cmd_ticket)

    en = sub.add_parser("enrich", help="attach ASN, first-seen and observed names to every finding")
    en.add_argument("--json-path", required=True, help="analysis JSON written with --enrich")
    en.add_argument("--out", default="enriched.json")
    en.add_argument("--blocklist", help="optional address blocklist snapshot (address,threat,first_seen)")
    en.add_argument("--asn", default=DEFAULT_ASN if os.path.exists(DEFAULT_ASN) else None)
    en.set_defaults(func=cmd_enrich)

    ex = sub.add_parser("explain", help="say what a finding means, in plain language")
    ex.add_argument("--json-path", required=True, help="analysis JSON holding the findings")
    ex.add_argument("--limit", type=int, default=0, help="explain at most this many, strongest first")
    ex.set_defaults(func=cmd_explain)

    ex = sub.add_parser("export", help="write a finding as a Sigma rule and a STIX 2.1 indicator, validated")
    ex.add_argument("--json-path", required=True, help="analysis JSON holding the findings")
    ex.add_argument("--format", default="both", choices=["sigma", "stix", "both"])
    ex.add_argument("--out", required=True, help="directory for Sigma rules, or the STIX file path")
    ex.add_argument("--all", action="store_true",
                    help="export every candidate, not only findings that crossed a published line")
    ex.set_defaults(func=cmd_export)

    cs = sub.add_parser("case", help="cases and suppressions: take a finding, move it, remember the decision")
    cs.add_argument("action", choices=["list", "import", "mark", "suppressions"])
    cs.add_argument("--store", default="cases.json")
    cs.add_argument("--id", help="case id for `mark`")
    cs.add_argument("--state", help="new, triaged, escalated, benign or closed")
    cs.add_argument("--reason", default="")
    cs.add_argument("--by", default="")
    cs.add_argument("--scope", default="endpoint", choices=list(triage.SCOPES))
    cs.add_argument("--json-path", help="analysis JSON for `import`")
    cs.add_argument("--json", action="store_true", help="machine-readable output for `list` and `suppressions`")
    cs.set_defaults(func=cmd_case)

    w = sub.add_parser("watch", help="follow a directory and analyse each capture that lands in it")
    w.add_argument("directory")
    w.add_argument("--cases", default="cases.json", help="case store the new findings are queued into")
    w.add_argument("--interval", type=float, default=2.0, help="seconds between passes")
    w.add_argument("--settle", type=float, default=2.0,
                   help="a file must be unchanged for this many seconds before it is read")
    w.add_argument("--min-score", type=float, default=50.0)
    w.add_argument("--once", action="store_true", help="one pass over the directory, then exit")
    w.add_argument("--json", help="write a JSON summary of the pass here, or - for stdout")
    w.add_argument("--sensor", help="label decisions are recorded against; default: the directory name")
    w.add_argument("--popular", default=DEFAULT_POPULAR)
    w.add_argument("--ja3")
    w.add_argument("--asn", default=DEFAULT_ASN)
    w.set_defaults(func=cmd_watch)

    s = sub.add_parser("serve", help="serve the local web demo")
    s.add_argument("--results", default="results")
    s.add_argument("--port", type=int, default=8000)
    s.add_argument("--bind", default="127.0.0.1")
    s.add_argument("--popular", default=DEFAULT_POPULAR if os.path.exists(DEFAULT_POPULAR) else None)
    s.add_argument("--ja3")
    s.add_argument("--asn", default=DEFAULT_ASN if os.path.exists(DEFAULT_ASN) else None)
    s.add_argument("--cases", default="cases.json",
                   help="case and suppression store the console reads and writes")
    s.set_defaults(func=cmd_serve)

    fi = sub.add_parser("fetch-intel", help="download the public intel tables (Tranco, abuse.ch JA3, iptoasn)")
    fi.add_argument("--dest", default=data_dir())
    fi.set_defaults(func=cmd_fetch_intel)

    fc = sub.add_parser("fetch-captures", help="download and unpack the labelled captures")
    fc.add_argument("--manifest", default="data/manifest.json")
    fc.add_argument("--dest", default="captures")
    fc.add_argument("--only", action="append")
    fc.set_defaults(func=cmd_fetch_captures)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    # Without this, `python -m beaconhunter.cli` imports the module, calls nothing, and
    # exits 0: a silent no-op that looks like a successful run. The console script calls
    # main() directly, so both entries now do the same thing.
    raise SystemExit(main())
