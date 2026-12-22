#!/bin/bash
set -u
cd /workspace/beaconhunter/docs/demo
cp /tmp/cap/out/2026-09-08-XWorm-post-infection-traffic.pcap _test.pcap
python3 -m http.server 8031 >/tmp/http2.log 2>&1 &
SRV=$!
sleep 1
timeout 110 google-chrome --headless=new --disable-gpu --no-sandbox --virtual-time-budget=90000 --dump-dom http://127.0.0.1:8031/_test.html > /tmp/dom.html 2>/tmp/chrome.err
kill $SRV 2>/dev/null
grep -o -E 'RESULT[^<]*|ERROR[^<]*|MSG[^<]*' /tmp/dom.html | tail -6
