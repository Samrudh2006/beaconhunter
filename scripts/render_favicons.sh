#!/bin/bash
# Render the mark at favicon sizes from the SVG, with transparency.
set -eu
cd /workspace/beaconhunter
OUT=beaconhunter/web
for size in 16 32 180; do
  cat > /tmp/fav-$size.html <<HTML
<!doctype html><html><head><style>html,body{margin:0;padding:0;background:transparent}svg{display:block}</style></head>
<body><img src="file:///workspace/beaconhunter/$OUT/favicon.svg" width="$size" height="$size"></body></html>
HTML
  google-chrome --headless=new --disable-gpu --no-sandbox --hide-scrollbars \
    --default-background-color=00000000 --window-size=$size,$size \
    --screenshot=$OUT/favicon-$size.png --virtual-time-budget=1500 \
    file:///tmp/fav-$size.html >/dev/null 2>&1
done
ls -la $OUT/favicon-*.png
