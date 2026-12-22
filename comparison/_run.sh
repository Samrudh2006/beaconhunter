#!/bin/bash
set -eu
cd /workspace/beaconhunter
python3 -m comparison.run --captures /tmp/cap/out --out comparison/results.json
