#!/bin/bash
set -u
cd /workspace/beaconhunter/docs/demo
python3 -m http.server 8032 >/tmp/http3.log 2>&1 &
SRV=$!
sleep 1
node /workspace/beaconhunter/scripts/_e2e.js
RC=$?
kill $SRV 2>/dev/null
exit $RC
