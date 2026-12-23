#!/usr/bin/env python3
"""Write a CycloneDX SBOM for the package this repository publishes.

An enterprise that will not run a scanner without an SBOM is a real reader of
this repository, and the honest SBOM for a tool with no third-party dependencies
is short: the package itself, its Python floor, its licence, and the fact that
there is nothing else in it. That is worth stating precisely, because "no
dependencies" is the claim a supply-chain review cares about most.

The file is generated, never hand-edited, and it is validated with the official
CycloneDX schema validator as it is written - a file nothing accepts is worse
than no file. It carries no timestamp, so the same source always produces the
same bytes and `--check` can diff it.

    python scripts/build_sbom.py           # write sbom.cdx.json
    python scripts/build_sbom.py --check    # fail if the committed file is stale
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TARGET = os.path.join(ROOT, "sbom.cdx.json")
SPEC = "CycloneDX 1.5"


def _read(*parts: str) -> str:
    with open(os.path.join(ROOT, *parts), encoding="utf-8") as handle:
        return handle.read()


def _pyproject() -> dict:
    text = _read("pyproject.toml")
    def value(key: str, default: str = "") -> str:
        match = re.search(r'^%s\s*=\s*(.+)$' % key, text, re.M)
        return match.group(1).strip().strip('"') if match else default
    urls = dict(re.findall(r'^(\w+)\s*=\s*"([^"]+)"$', text.split("[project.urls]", 1)[-1], re.M))
    return {
        "name": value("name"),
        "description": value("description"),
        "requires_python": value("requires-python"),
        "licence": "MIT",
        "urls": urls,
        "dependencies": [] if re.search(r"^dependencies\s*=\s*\[\s*\]", text, re.M) else None,
    }


def _version() -> str:
    match = re.search(r'__version__\s*=\s*"([^"]+)"', _read("beaconhunter", "__init__.py"))
    if not match:
        raise SystemExit("no __version__ in beaconhunter/__init__.py")
    return match.group(1)


def build() -> dict:
    meta = _pyproject()
    if meta["dependencies"] is None:
        raise SystemExit("pyproject declares dependencies; this generator assumes none "
                         "and must be extended rather than quietly writing an empty list")
    name, version = meta["name"], _version()
    purl = "pkg:pypi/%s@%s" % (name, version)
    refs = [{"type": "vcs", "url": meta["urls"].get("Repository", "")},
            {"type": "website", "url": meta["urls"].get("Homepage", "")},
            {"type": "distribution", "url": "https://pypi.org/project/%s/" % name}]
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "tools": {"components": [{
                "type": "application", "name": "build_sbom.py",
                "version": "1", "description": "Generated from pyproject.toml and the package version"}]},
            "component": {
                "type": "application",
                "bom-ref": purl,
                "name": name,
                "version": version,
                "description": meta["description"],
                "licenses": [{"license": {"id": meta["licence"]}}],
                "purl": purl,
                "externalReferences": [ref for ref in refs if ref["url"]],
                "properties": [
                    {"name": "python:requires", "value": meta["requires_python"]},
                    {"name": "dependencies:third-party", "value": "none"},
                ],
            },
        },
        "components": [],
        "dependencies": [{"ref": purl, "dependsOn": []}],
    }


def validate(text: str) -> list:
    """The official validator, not our opinion of the schema."""
    try:
        from cyclonedx.schema import SchemaVersion
        from cyclonedx.validation.json import JsonStrictValidator
    except ImportError:
        return ["cyclonedx-python-lib is not installed; cannot validate"]
    try:
        error = JsonStrictValidator(SchemaVersion.V1_5).validate_str(text)
    except Exception as exc:  # MissingOptionalDependencyException, and anything else
        # The validator needs the "json-validation" extra; without it this raises
        # rather than validating, and a check that quietly passes when it could
        # not run is worse than no check. CI installs the extra, and this message
        # is what tells the next person why.
        return ["the CycloneDX validator could not run (%s: %s); install "
                "cyclonedx-python-lib[json-validation]" % (type(exc).__name__, exc)]
    return [] if error is None else [str(error)]


def render() -> str:
    text = json.dumps(build(), indent=2, ensure_ascii=False, sort_keys=True) + "\n"
    problems = validate(text)
    if problems:
        raise SystemExit("the generated SBOM does not validate against %s:\n  %s"
                         % (SPEC, "\n  ".join(problems)))
    return text


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    text = render()
    if args.check:
        try:
            current = open(TARGET, encoding="utf-8").read()
        except OSError:
            print("sbom.cdx.json is missing; run python scripts/build_sbom.py", file=sys.stderr)
            return 1
        if current != text:
            with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as handle:
                handle.write(text)
            print("sbom.cdx.json is stale; run python scripts/build_sbom.py (regenerated: %s)"
                  % handle.name, file=sys.stderr)
            return 1
        print("sbom.cdx.json matches its generator and validates against %s" % SPEC)
        return 0
    with open(TARGET, "w", encoding="utf-8") as handle:
        handle.write(text)
    print("wrote sbom.cdx.json for %s, validates against %s" % (_pyproject()["name"], SPEC))
    return 0


if __name__ == "__main__":
    sys.exit(main())
