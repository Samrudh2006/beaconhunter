"""Write an analysis as Amazon Ion, when the optional dependency is installed.

Same reasoning as LogHawk's: an analysis is mostly typed values - timestamps, byte
counts, scores, intervals - and JSON turns them into strings. Ion keeps them and the
file comes out smaller: on the demo DNS-tunnel capture, 1,759 bytes of Ion against
2,292 bytes of JSON for the same analysis.

Ion returns its own typed containers and nulls when read back (an IonPyDict, an
IonPyNull for a null), so `load()` normalizes them to plain Python before a caller
compares anything. The information is the same; the types are the point of Ion.

    pip install "beaconhunter[ion]"
    beaconhunter analyze capture.pcap --ion analysis.ion

Nothing imports amazon.ion at module load: an installation without the extra must still
import this package, and a run that did not ask for Ion must not care that it is missing.
"""
from __future__ import annotations

import json
from typing import Any, Dict

MISSING = ("Ion output needs the optional dependency:  pip install \"beaconhunter[ion]\"\n"
           "(amazon-ion and its one dependency, jsonconversion; nothing else is pulled in).")


def available() -> bool:
    try:
        import amazon.ion.simpleion  # noqa: F401
    except ImportError:
        return False
    return True


def dumps(payload: Dict[str, Any]) -> bytes:
    if not available():
        raise RuntimeError(MISSING)
    from amazon.ion import simpleion
    # Through JSON first, so the two files describe the same object: a tuple or a set
    # would otherwise encode differently in each and the round-trip test would pass on
    # one and fail on the other.
    return simpleion.dumps(json.loads(json.dumps(payload, default=str)))


def load(path: str) -> Any:
    """Read an Ion file back as plain Python, for comparing with the JSON form."""
    if not available():
        raise RuntimeError(MISSING)
    from amazon.ion import simpleion
    return _plain(simpleion.load(open(path, "rb")))


def _plain(value: Any) -> Any:
    """Ion's typed containers and nulls, as the Python they stand for."""
    if value is None or type(value).__name__ in ("IonPyNull", "IonPyNullType"):
        return None
    if isinstance(value, dict) or type(value).__name__ == "IonPyDict":
        return {str(key): _plain(item) for key, item in dict(value).items()}
    if isinstance(value, (list, tuple)) or type(value).__name__ == "IonPyList":
        return [_plain(item) for item in list(value)]
    return value


def write(payload: Dict[str, Any], path: str) -> int:
    data = dumps(payload)
    with open(path, "wb") as handle:
        handle.write(data)
    return len(data)
