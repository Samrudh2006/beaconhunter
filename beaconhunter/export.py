"""Take a finding into a SOC: Sigma rules and STIX 2.1 indicators.

An alert that cannot leave the tool is not an alert. This module writes the two
formats a SOC actually ingests - a Sigma rule for Splunk or Elastic, and a STIX
2.1 bundle for a threat-intel platform - and then does the part most exporters
skip: it reads its own output back and checks that the rule matches the finding
that produced it and nothing else, and that the STIX object is valid and says
what the finding said.

No YAML library and no STIX library: both formats are emitted as text and JSON
by hand, so the module runs wherever the engine runs, including in the browser
build. That also means the emitter and the validator are the only two things
that have to agree, which is exactly the pair this module tests.

  beaconhunter export --json result.json --format sigma --out rules/
  beaconhunter export --json result.json --format stix --out indicators.json
"""

from __future__ import annotations

import datetime
import hashlib
import json
import re
import uuid
from typing import Optional

STIX_SPEC = "2.1"
# A fixed namespace so the same finding always yields the same STIX id, which
# matters when a platform deduplicates by id.
STIX_NAMESPACE = uuid.UUID("6d1f5b1e-2f2a-4b8e-9a55-6b8f2b0c9d11")


def _quote(value: str) -> str:
    """YAML single-quoted scalar: only the single quote needs escaping."""
    return "'" + str(value).replace("'", "''") + "'"


def _now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _level(score: float) -> str:
    if score >= 80:
        return "high"
    if score >= 70:
        return "medium"
    return "low"


def _declared_note(finding: dict) -> str:
    """The operator's declaration, carried into whatever this finding becomes.

    An annotation that lives only in the terminal is lost the moment the finding is
    exported as a rule or a bundle - and the export is the artefact that travels to
    another team. It goes in the description, never in the detection block: the rule
    must match exactly what it matched before, or the annotation would have changed
    what fires.
    """
    note = finding.get("declared") or {}
    if not note:
        return ""
    who = note.get("note") or "declared infrastructure"
    when = note.get("declared_on") or "no date given"
    source = note.get("source") or "a declarations file"
    return ("Declared infrastructure: %s (declared %s, from %s). This rule is annotated, "
            "not suppressed." % (who, when, source))


def _description(finding: dict, client: str, score: float) -> str:
    """The rule's description, with the operator's declaration appended if there is one."""
    text = ("Flagged from host %s with a score of %.1f. %s"
            % (client or "unknown", score,
               "; ".join(finding.get("reasons", [])[:2]) or "no reasons recorded"))
    note = _declared_note(finding)
    if note:
        text = text.rstrip(".") + ". " + note
    return text


def sigma_rule(finding: dict, *, product: str = "beaconhunter") -> str:
    """A Sigma rule for one flagged destination on one host.

    The rule matches the destination address and port as they appear in a
    firewall or proxy log, and nothing else: a Sigma rule is a matching rule,
    not a detector, and pretending otherwise would ship a rule that fires on
    every connection to that address whatever its shape.
    """
    domain = finding.get("domain")
    if domain and not finding.get("server"):
        return _sigma_dns_rule(finding, domain, product=product)
    server = finding.get("server", "")
    port = int(finding.get("server_port", finding.get("port", 0)) or 0)
    client = finding.get("client", "")
    score = float(finding.get("score", 0.0))
    method = finding.get("method", "beacon")
    title = "BeaconHunter %s to %s:%d" % (method, server, port)
    lines = [
        "title: %s" % _quote(title),
        "id: %s" % uuid.uuid5(STIX_NAMESPACE, "sigma|%s|%s|%s" % (client, server, port)),
        "status: experimental",
        "description: %s" % _quote(_description(finding, client, score)),
        "author: %s" % _quote(product),
        "date: %s" % _now()[:10].replace("-", "/"),
        "logsource:",
        "  category: firewall",
        "detection:",
        "  selection_destination:",
        "    dst_ip: %s" % _quote(server),
        "    dst_port: %d" % port,
        "  condition: selection_destination",
        "falsepositives:",
        "  - a benign service at this address that the monitored host legitimately polls",
        "level: %s" % _level(score),
        "tags:",
        "  - attack.t1071.001",
    ]
    return "\n".join(lines) + "\n"


def _sigma_dns_rule(finding: dict, domain: str, *, product: str = "beaconhunter") -> str:
    """A Sigma rule for a DNS tunnel: the queries under one name, at a DNS logsource.

    A tunnel finding has no destination address and no port - it is a host asking
    thousands of questions under one name - so the firewall rule the beacon exporter
    writes came out with an empty dst_ip and a port of 0, and the validator said so:
    "the rule does not match the finding it was generated from". This is the rule
    that shape actually describes.
    """
    client = finding.get("client", "")
    score = float(finding.get("score", 0.0))
    suffix = domain if domain.startswith(".") else "." + domain
    title = "BeaconHunter dns_tunnel under %s" % domain
    lines = [
        "title: %s" % _quote(title),
        "id: %s" % uuid.uuid5(STIX_NAMESPACE, "sigma|dns|%s|%s" % (client, domain)),
        "status: experimental",
        "description: %s" % _quote(_description(finding, client, score)),
        "author: %s" % _quote(product),
        "date: %s" % _now()[:10].replace("-", "/"),
        "logsource:",
        "  category: dns",
        "detection:",
        "  selection_domain:",
        "    query|endswith: %s" % _quote(suffix),
        "  condition: selection_domain",
        "falsepositives:",
        "  - a service under this name the monitored host legitimately resolves often",
        "level: %s" % _level(score),
        "tags:",
        "  - attack.t1071.004",
    ]
    return "\n".join(lines) + "\n"


def _unquote(value: str):
    value = value.strip()
    if len(value) >= 2 and value[0] == "'" and value[-1] == "'":
        return value[1:-1].replace("''", "'")
    if re.fullmatch(r"-?\d+", value):
        return int(value)
    return value


# Sigma's tag grammar: a tag is a namespaced identifier, and under `attack.`
# the only things that exist are technique (t), group (g) and software (s)
# identifiers. A tactic name is not one of them, which is what the official
# sigma-cli check reported for the tag this exporter used to write.
SIGMA_ATTACK_TAG = re.compile(r"^attack\.(t\d{4}(\.\d{3})?|g\d{4}|s\d{4})$")


def _tags(text: str) -> list:
    tags, seen = [], False
    for line in text.splitlines():
        if line.startswith("tags:"):
            seen = True
            continue
        if seen:
            stripped = line.strip()
            if not stripped.startswith("- "):
                break
            tags.append(stripped[2:].strip().strip("'\""))
    return tags


def validate_sigma(text: str, finding: dict, *, decoys: Optional[list] = None) -> list[str]:
    """Problems with a rule, checked by matching it against its own finding.

    A rule that does not match the finding it came from is wrong; a rule that
    also matches a decoy destination is too wide. Both are checked against the
    emitted text, not against the objects that produced it.
    """
    problems: list[str] = []
    for tag in _tags(text):
        if not SIGMA_ATTACK_TAG.match(tag):
            problems.append("tag %s is not a Sigma ATT&CK tag" % tag)
    for key in ("title", "logsource", "detection", "level"):
        if "\n%s:" % key not in "\n" + text:
            problems.append("missing required key %s" % key)
    selection = _selection(text)
    if not selection:
        problems.append("no selection block could be read back")
        return problems
    if not _matches(selection, finding):
        problems.append("the rule does not match the finding it was generated from")
    for decoy in decoys or []:
        if _matches(selection, decoy):
            problems.append("the rule also matches %s:%s"
                            % (decoy.get("server"), decoy.get("server_port")))
    return problems


def _selection(text: str) -> dict:
    """The field map under detection: selection_destination: in the emitted rule."""
    fields: dict = {}
    inside = False
    for raw in text.splitlines():
        if raw.strip() in ("selection_destination:", "selection_domain:"):
            inside = True
            continue
        if inside:
            if not raw.startswith("    "):
                break
            key, _, value = raw.strip().partition(":")
            fields[key.strip()] = _unquote(value)
    return fields


def _matches(selection: dict, finding: dict) -> bool:
    suffix = selection.get("query|endswith")
    if suffix:
        # The finding carries the tunnelled name and a sample of the queries under
        # it; the rule is about the queries, so either has to end with the suffix.
        names = [finding.get("domain", "")] + list(finding.get("sample_names") or [])
        bare = suffix[1:] if suffix.startswith(".") else suffix
        return any(name == bare or name.endswith(suffix) for name in names if name)
    server = finding.get("server")
    port = int(finding.get("server_port", finding.get("port", 0)) or 0)
    return selection.get("dst_ip") == server and selection.get("dst_port") == port


def _stix_declared(finding: dict) -> dict:
    """The declaration as STIX custom properties, or nothing when there is none."""
    note = finding.get("declared") or {}
    if not note:
        return {}
    return {
        "x_beaconhunter_declared": {
            "host": note.get("host"),
            "destination": note.get("destination"),
            "note": note.get("note") or "",
            "declared_on": note.get("declared_on") or "",
            "source": note.get("source") or "",
            "treatment": "annotated, not suppressed",
        }
    }


def stix_indicator(finding: dict) -> dict:
    domain = finding.get("domain")
    if domain and not finding.get("server"):
        return _stix_domain_indicator(finding, domain)
    server = finding.get("server", "")
    port = int(finding.get("server_port", finding.get("port", 0)) or 0)
    score = float(finding.get("score", 0.0))
    now = _now()
    identifier = "indicator--%s" % uuid.uuid5(
        STIX_NAMESPACE, "stix|%s|%s|%d" % (finding.get("client", ""), server, port))
    return {
        "type": "indicator",
        "spec_version": STIX_SPEC,
        "id": identifier,
        "created": now,
        "modified": now,
        "name": "BeaconHunter %s to %s:%d" % (finding.get("method", "beacon"), server, port),
        "description": _stix_description(finding, score),
        "indicator_types": ["malicious-activity"],
        "pattern": "[ipv4-addr:value = '%s' AND network-traffic:dst_port = %d]" % (server, port),
        "pattern_type": "stix",
        "valid_from": now,
        "confidence": int(max(0, min(100, round(score)))),
        "labels": ["c2", finding.get("method", "beacon")],
        **_stix_declared(finding),
    }


def _stix_description(finding: dict, score: float) -> str:
    text = ("Flagged with a score of %.1f from host %s. %s"
            % (score, finding.get("client", ""),
               "; ".join(finding.get("reasons", [])[:2]) or "no reasons recorded"))
    note = _declared_note(finding)
    if note:
        text = text.rstrip(".") + ". " + note
    return text


def _stix_domain_indicator(finding: dict, domain: str) -> dict:
    """A tunnel is a name, not an address: the indicator is the domain."""
    score = float(finding.get("score", 0.0))
    now = _now()
    identifier = "indicator--%s" % uuid.uuid5(
        STIX_NAMESPACE, "stix|dns|%s|%s" % (finding.get("client", ""), domain))
    return {
        "type": "indicator",
        "spec_version": STIX_SPEC,
        "id": identifier,
        "created": now,
        "modified": now,
        "name": "BeaconHunter dns_tunnel under %s" % domain,
        "description": _stix_description(finding, score),
        "indicator_types": ["malicious-activity"],
        "pattern": "[domain-name:value = '%s']" % domain,
        "pattern_type": "stix",
        "valid_from": now,
        "confidence": int(max(0, min(100, round(score)))),
        "labels": ["c2", "dns_tunnel"],
        **_stix_declared(finding),
    }


def stix_bundle(finding: dict) -> dict:
    indicator = stix_indicator(finding)
    return {
        "type": "bundle",
        "id": "bundle--%s" % uuid.uuid5(STIX_NAMESPACE, indicator["id"]),
        "objects": [indicator],
    }


STIX_PATTERN = re.compile(
    r"^\[ipv4-addr:value = '([0-9.]+)' AND network-traffic:dst_port = (\d+)\]$")
# A DNS tunnel is a name rather than an address and a port, so its indicator is a
# domain-name pattern. The subset is still closed: these two shapes and no others.
STIX_DOMAIN_PATTERN = re.compile(r"^\[domain-name:value = '([^'\]]+)'\]$")


def validate_stix(bundle: dict, finding: dict) -> list[str]:
    """Problems with a STIX bundle, checked against the finding it came from."""
    problems: list[str] = []
    if bundle.get("type") != "bundle":
        problems.append("not a bundle")
    if not str(bundle.get("id", "")).startswith("bundle--"):
        problems.append("bundle id is not a STIX id")
    objects = bundle.get("objects") or []
    if len(objects) != 1:
        problems.append("expected exactly one object, found %d" % len(objects))
        return problems
    indicator = objects[0]
    if indicator.get("type") != "indicator":
        problems.append("object is not an indicator")
    if indicator.get("spec_version") != STIX_SPEC:
        problems.append("spec_version is not %s" % STIX_SPEC)
    if not str(indicator.get("id", "")).startswith("indicator--"):
        problems.append("indicator id is not a STIX id")
    for key in ("created", "modified", "valid_from"):
        value = indicator.get(key, "")
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", str(value)):
            problems.append("%s is not an RFC 3339 UTC timestamp" % key)
    pattern = str(indicator.get("pattern", ""))
    match = STIX_PATTERN.match(pattern)
    domain_match = STIX_DOMAIN_PATTERN.match(pattern)
    if match:
        if match.group(1) != finding.get("server"):
            problems.append("pattern address does not match the finding")
        if int(match.group(2)) != int(finding.get("server_port", finding.get("port", 0)) or 0):
            problems.append("pattern port does not match the finding")
    elif domain_match:
        if domain_match.group(1) != finding.get("domain"):
            problems.append("pattern domain does not match the finding")
    else:
        problems.append("pattern is not in the emitted subset")
    if indicator.get("pattern_type") != "stix":
        problems.append("pattern_type is not stix")
    return problems


def export(finding: dict) -> dict:
    """Both formats for one finding, with their validation results."""
    rule = sigma_rule(finding)
    bundle = stix_bundle(finding)
    if finding.get("domain") and not finding.get("server"):
        decoy = {**finding, "domain": "example.invalid", "sample_names": ["a.example.invalid"]}
    else:
        decoy = {**finding, "server": "192.0.2.1", "server_port": 65000}
    return {
        "finding_id": finding.get("id") or hashlib.sha1(
            ("%s|%s|%s" % (finding.get("client"), finding.get("server"),
                           finding.get("server_port"))).encode()).hexdigest()[:16],
        "sigma": rule,
        "stix": bundle,
        "declared": finding.get("declared") or None,
        "sigma_problems": validate_sigma(rule, finding, decoys=[decoy]),
        "stix_problems": validate_stix(bundle, finding),
    }
