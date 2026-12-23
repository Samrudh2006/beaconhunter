"""BeaconHunter: C2 beacon, session, DNS-tunnel and TLS-fingerprint detection.

The version lives here and nowhere else. `pyproject.toml` reads it through
`[tool.setuptools.dynamic]`, the engine stamps it into every result file, and
`beaconhunter --version` prints it, so a wheel cannot claim a version the code
does not have.
"""

__version__ = "1.0.1"

__all__ = ["__version__"]
