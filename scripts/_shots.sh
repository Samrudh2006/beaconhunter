#!/bin/bash
set -u
cd /workspace/beaconhunter/docs/demo
python3 -m http.server 8033 >/tmp/http4.log 2>&1 &
SRV=$!
sleep 1
node /workspace/beaconhunter/scripts/_shots.js
RC=$?
kill $SRV 2>/dev/null
exit $RC
