"""Make the repository's own modules importable however the tests are run.

Half the suite loads a sibling script with ``importlib`` by path, and that script imports
its neighbours (``atomic_io``, ``render_figures``, ``build_static``) the way the CLI does:
as top-level modules on ``sys.path``. Under ``python3 -m unittest`` from the repository
root that works, because the test module has already put ``scripts/`` on the path. Under
``python3 -m pytest tests/...`` nothing has, so eleven tests in test_static_build.py failed
with ``ModuleNotFoundError: No module named 'atomic_io'`` - not a missing package, since
``scripts/atomic_io.py`` is in this repository, but a path the runner never set up.

A failure that depends on which runner you use is a failure nobody can read: the same
commit was green in CI and red for a reader. Setting the path here, once, is the class
fix - the alternative was a skip list that would have hidden a real import gap and told
every later reader the suite cannot run here.
"""
from __future__ import annotations

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for path in (ROOT, os.path.join(ROOT, "scripts")):
    if path not in sys.path:
        sys.path.insert(0, path)
